package engine

import (
	"bytes"
	"encoding/binary"
	"runtime"
	"testing"

	"github.com/cilium/ebpf/asm"
)

func TestBuildTCProgramAllVariants(t *testing.T) {
	variants := []struct {
		name string
		opts TCProgOpts
	}{
		{"egress_edt_ecn", TCProgOpts{IsEgress: true, EnableEDT: true, EnableECN: true, GlobalCfgFD: 3, PortCfgFD: 4, PortStateFD: 5}},
		{"egress_edt_noecn", TCProgOpts{IsEgress: true, EnableEDT: true, EnableECN: false, GlobalCfgFD: 3, PortCfgFD: 4, PortStateFD: 5}},
		{"egress_gcra_ecn", TCProgOpts{IsEgress: true, EnableEDT: false, EnableECN: true, GlobalCfgFD: 3, PortCfgFD: 4, PortStateFD: 5}},
		{"egress_gcra_noecn", TCProgOpts{IsEgress: true, EnableEDT: false, EnableECN: false, GlobalCfgFD: 3, PortCfgFD: 4, PortStateFD: 5}},
		{"ingress_gcra_ecn", TCProgOpts{IsEgress: false, EnableEDT: false, EnableECN: true, GlobalCfgFD: 3, PortCfgFD: 4, PortStateFD: 5}},
		{"ingress_gcra_noecn", TCProgOpts{IsEgress: false, EnableEDT: false, EnableECN: false, GlobalCfgFD: 3, PortCfgFD: 4, PortStateFD: 5}},
	}

	allowedBuiltins := map[asm.BuiltinFunc]bool{
		asm.FnMapLookupElem: true,
		asm.FnKtimeGetNs:    true,
		asm.FnGetPrandomU32: true,
		asm.FnSkbLoadBytes:  true,
		asm.FnSkbEcnSetCe:   true,
	}

	for _, tc := range variants {
		t.Run(tc.name, func(t *testing.T) {
			insns := BuildTCProgram(tc.opts)
			if len(insns) == 0 {
				t.Fatal("empty instructions")
			}
			if len(insns) > 200 {
				t.Fatalf("unexpectedly large BPF program: %d instructions", len(insns))
			}

			// 1. On Linux, marshal the full instruction stream end-to-end.
			// On non-Linux (e.g. Windows dev hosts), cilium/ebpf rejects Linux builtin calls in
			// Marshal(), so we verify every non-builtin instruction via Marshal() and check
			// builtin functions explicitly.
			if runtime.GOOS == "linux" {
				var buf bytes.Buffer
				if err := insns.Marshal(&buf, binary.LittleEndian); err != nil {
					t.Fatalf("Marshal(LittleEndian) failed: %v", err)
				}
			} else {
				for i, ins := range insns {
					if ins.IsBuiltinCall() {
						fn := asm.BuiltinFunc(ins.Constant)
						if !allowedBuiltins[fn] {
							t.Fatalf("insn %d calls unexpected builtin %v", i, fn)
						}
						continue
					}
					if ins.OpCode.Class().IsJump() && ins.Reference() != "" {
						// Jump offsets are patched by Instructions.Marshal; verify opcode itself.
						cp := ins
						cp.Offset = 1
						var b bytes.Buffer
						if _, err := cp.Marshal(&b, binary.LittleEndian); err != nil {
							t.Fatalf("insn %d (%v) marshal failed: %v", i, ins, err)
						}
						continue
					}
					var b bytes.Buffer
					if _, err := ins.Marshal(&b, binary.LittleEndian); err != nil {
						t.Fatalf("insn %d (%v) marshal failed: %v", i, ins, err)
					}
				}
			}

			// 2. Verify every instruction has valid opcode, stack bounds [-64, 0), and alignment.
			seenReturn := false
			seenECNCall := false
			seenPrandomCall := false
			seenTstampWrite := false
			for i, ins := range insns {
				if ins.OpCode == asm.InvalidOpCode {
					t.Fatalf("insn %d has InvalidOpCode", i)
				}
				if ins.OpCode.JumpOp() == asm.Exit {
					seenReturn = true
				}
				if ins.IsBuiltinCall() && asm.BuiltinFunc(ins.Constant) == asm.FnSkbEcnSetCe {
					seenECNCall = true
				}
				if ins.IsBuiltinCall() && asm.BuiltinFunc(ins.Constant) == asm.FnGetPrandomU32 {
					seenPrandomCall = true
				}
				if ins.OpCode.Class().IsStore() && ins.Dst == asm.R6 && ins.Offset == skbOffTstamp {
					seenTstampWrite = true
				}
				// Stack bounds and natural alignment checks for R10 (FP) accesses.
				if (ins.OpCode.Class().IsLoad() && ins.Src == asm.R10) ||
					(ins.OpCode.Class().IsStore() && ins.Dst == asm.R10) {
					off := int(ins.Offset)
					sz := ins.OpCode.Size().Sizeof()
					if off < -64 || off+sz > 0 {
						t.Fatalf("insn %d (%v): stack access [%d, %d) out of [-64, 0)", i, ins, off, off+sz)
					}
					if sz > 1 && off%sz != 0 {
						t.Fatalf("insn %d (%v): unaligned stack access offset=%d size=%d", i, ins, off, sz)
					}
				}
			}

			if !seenReturn {
				t.Fatal("program has no Return/Exit instruction")
			}
			if tc.opts.EnableECN != seenECNCall {
				t.Fatalf("EnableECN=%v but seenECNCall=%v", tc.opts.EnableECN, seenECNCall)
			}
			wantTstamp := tc.opts.IsEgress && tc.opts.EnableEDT
			if wantTstamp != seenTstampWrite {
				t.Fatalf("wantTstamp=%v but seenTstampWrite=%v", wantTstamp, seenTstampWrite)
			}
			// Early RED (prandom) must be present ONLY in non-EDT programs (ingress & non-EDT egress).
			wantPrandom := !wantTstamp
			if wantPrandom != seenPrandomCall {
				t.Fatalf("wantPrandom=%v but seenPrandomCall=%v", wantPrandom, seenPrandomCall)
			}

			// 3. Verify all jump targets exist and strictly jump forward (loop-free guarantee).
			symOffsets, err := insns.SymbolOffsets()
			if err != nil {
				t.Fatalf("SymbolOffsets failed: %v", err)
			}
			symIdx := make(map[string]int)
			for i, ins := range insns {
				if s := ins.Symbol(); s != "" {
					symIdx[s] = i
				}
			}
			for i, ins := range insns {
				if ref := ins.Reference(); ref != "" && ins.OpCode.Class().IsJump() && !ins.IsFunctionCall() {
					if _, ok := symOffsets[ref]; !ok {
						t.Fatalf("insn %d references missing symbol %q", i, ref)
					}
					target := symIdx[ref]
					if target <= i {
						t.Fatalf("insn %d has backward jump to %q (%d): loops prohibited", i, ref, target)
					}
				}
			}

			// 4. Static register-initialization check across all forward control-flow paths
			//    (verifies no clobbered R1..R5 is read after a helper Call and R0 is always set before Exit).
			verifyRegisterLiveness(t, insns, symIdx)
		})
	}
}

func verifyRegisterLiveness(t *testing.T, insns asm.Instructions, symIdx map[string]int) {
	t.Helper()

	type state struct {
		pc   int
		init uint16 // bitmask of initialized registers R0..R10
	}

	// Entry: R1 (ctx) and R10 (FP) are initialized.
	startMask := uint16((1 << asm.R1) | (1 << asm.R10))
	queue := []state{{pc: 0, init: startMask}}
	visited := make(map[state]bool)

	has := func(mask uint16, r asm.Register) bool { return mask&(1<<r) != 0 }
	set := func(mask uint16, r asm.Register) uint16 { return mask | (1 << r) }
	clr := func(mask uint16, r asm.Register) uint16 { return mask &^ (1 << r) }

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if visited[cur] {
			continue
		}
		visited[cur] = true

		if cur.pc < 0 || cur.pc >= len(insns) {
			t.Fatalf("control flow fell off end of program at pc=%d", cur.pc)
		}
		ins := insns[cur.pc]
		cls := ins.OpCode.Class()
		mask := cur.init

		switch {
		case ins.IsBuiltinCall():
			fn := asm.BuiltinFunc(ins.Constant)
			switch fn {
			case asm.FnMapLookupElem:
				if !has(mask, asm.R1) || !has(mask, asm.R2) {
					t.Fatalf("pc=%d FnMapLookupElem missing R1/R2", cur.pc)
				}
			case asm.FnSkbLoadBytes:
				for _, r := range []asm.Register{asm.R1, asm.R2, asm.R3, asm.R4} {
					if !has(mask, r) {
						t.Fatalf("pc=%d FnSkbLoadBytes missing %v", cur.pc, r)
					}
				}
			case asm.FnSkbEcnSetCe:
				if !has(mask, asm.R1) {
					t.Fatalf("pc=%d FnSkbEcnSetCe missing R1", cur.pc)
				}
			case asm.FnKtimeGetNs, asm.FnGetPrandomU32:
				// takes no args
			}
			// Helper clobbers R1..R5 and writes return value to R0.
			mask = set(mask, asm.R0)
			for _, r := range []asm.Register{asm.R1, asm.R2, asm.R3, asm.R4, asm.R5} {
				mask = clr(mask, r)
			}
			queue = append(queue, state{pc: cur.pc + 1, init: mask})

		case cls.IsJump():
			op := ins.OpCode.JumpOp()
			if op == asm.Exit {
				if !has(mask, asm.R0) {
					t.Fatalf("pc=%d Exit without initialized R0", cur.pc)
				}
				continue
			}
			if op == asm.Ja {
				queue = append(queue, state{pc: symIdx[ins.Reference()], init: mask})
				continue
			}
			// Conditional jump: reads Dst (and Src if RegSource).
			if !has(mask, ins.Dst) {
				t.Fatalf("pc=%d (%v) reads uninitialized %v", cur.pc, ins, ins.Dst)
			}
			if ins.OpCode.Source() == asm.RegSource && !has(mask, ins.Src) {
				t.Fatalf("pc=%d (%v) reads uninitialized %v", cur.pc, ins, ins.Src)
			}
			queue = append(queue, state{pc: cur.pc + 1, init: mask})
			queue = append(queue, state{pc: symIdx[ins.Reference()], init: mask})

		case cls.IsALU():
			op := ins.OpCode.ALUOp()
			if op == asm.Mov {
				if ins.OpCode.Source() == asm.RegSource && !has(mask, ins.Src) {
					t.Fatalf("pc=%d (%v) reads uninitialized %v", cur.pc, ins, ins.Src)
				}
				mask = set(mask, ins.Dst)
			} else {
				if !has(mask, ins.Dst) {
					t.Fatalf("pc=%d (%v) reads uninitialized %v", cur.pc, ins, ins.Dst)
				}
				if ins.OpCode.Source() == asm.RegSource && !has(mask, ins.Src) {
					t.Fatalf("pc=%d (%v) reads uninitialized %v", cur.pc, ins, ins.Src)
				}
			}
			queue = append(queue, state{pc: cur.pc + 1, init: mask})

		case cls == asm.LdClass: // LoadMapPtr / LoadImm
			mask = set(mask, ins.Dst)
			queue = append(queue, state{pc: cur.pc + 1, init: mask})

		case cls == asm.LdXClass: // LoadMem
			if !has(mask, ins.Src) {
				t.Fatalf("pc=%d (%v) reads uninitialized base %v", cur.pc, ins, ins.Src)
			}
			mask = set(mask, ins.Dst)
			queue = append(queue, state{pc: cur.pc + 1, init: mask})

		case cls == asm.StClass: // StoreImm
			if !has(mask, ins.Dst) {
				t.Fatalf("pc=%d (%v) writes through uninitialized %v", cur.pc, ins, ins.Dst)
			}
			queue = append(queue, state{pc: cur.pc + 1, init: mask})

		case cls == asm.StXClass: // StoreMem / AddAtomic
			if !has(mask, ins.Dst) || !has(mask, ins.Src) {
				t.Fatalf("pc=%d (%v) uses uninitialized register", cur.pc, ins)
			}
			queue = append(queue, state{pc: cur.pc + 1, init: mask})

		default:
			t.Fatalf("pc=%d unhandled opcode class %v", cur.pc, cls)
		}
	}
}
