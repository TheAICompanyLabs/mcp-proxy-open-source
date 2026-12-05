package sandbox

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tetratelabs/wazero"
)

func buildAdversarialWASIImportModule(importMod, importFunc string, sig funcSig, callArgs []byte, extraBody []byte) []byte {
	var mod bytes.Buffer
	mod.Write([]byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00})

	var typeSec bytes.Buffer
	appendULEB128(&typeSec, 2)
	typeSec.Write(encodeFuncType(sig))
	typeSec.Write(encodeFuncType(funcSig{params: nil, results: []byte{wasmI32}}))
	writeSection(&mod, 1, typeSec.Bytes())

	var impSec bytes.Buffer
	appendULEB128(&impSec, 1)
	writeString(&impSec, importMod)
	writeString(&impSec, importFunc)
	impSec.WriteByte(0x00)
	appendULEB128(&impSec, 0)
	writeSection(&mod, 2, impSec.Bytes())

	var funcSec bytes.Buffer
	appendULEB128(&funcSec, 1)
	appendULEB128(&funcSec, 1)
	writeSection(&mod, 3, funcSec.Bytes())

	var memSec bytes.Buffer
	appendULEB128(&memSec, 1)
	memSec.WriteByte(0x01)
	appendULEB128(&memSec, 1)
	appendULEB128(&memSec, 4)
	writeSection(&mod, 5, memSec.Bytes())

	var expSec bytes.Buffer
	appendULEB128(&expSec, 2)
	writeString(&expSec, "memory")
	expSec.WriteByte(0x02)
	appendULEB128(&expSec, 0)
	writeString(&expSec, "attack")
	expSec.WriteByte(0x00)
	appendULEB128(&expSec, 1)
	writeSection(&mod, 7, expSec.Bytes())

	var body bytes.Buffer
	appendULEB128(&body, 0)
	body.Write(callArgs)
	body.WriteByte(0x10)
	appendULEB128(&body, 0)
	body.Write(extraBody)
	body.WriteByte(0x0b)

	var codeSec bytes.Buffer
	appendULEB128(&codeSec, 1)
	appendULEB128(&codeSec, uint32(body.Len()))
	codeSec.Write(body.Bytes())
	writeSection(&mod, 10, codeSec.Bytes())

	return mod.Bytes()
}

func buildMemoryGrowAttackWasm(pages int64) []byte {
	var mod bytes.Buffer
	mod.Write([]byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00})

	var typeSec bytes.Buffer
	appendULEB128(&typeSec, 1)
	typeSec.Write(encodeFuncType(funcSig{params: nil, results: []byte{wasmI32}}))
	writeSection(&mod, 1, typeSec.Bytes())

	var funcSec bytes.Buffer
	appendULEB128(&funcSec, 1)
	appendULEB128(&funcSec, 0)
	writeSection(&mod, 3, funcSec.Bytes())

	var memSec bytes.Buffer
	appendULEB128(&memSec, 1)
	memSec.WriteByte(0x00)
	appendULEB128(&memSec, 1)
	writeSection(&mod, 5, memSec.Bytes())

	var expSec bytes.Buffer
	appendULEB128(&expSec, 2)
	writeString(&expSec, "memory")
	expSec.WriteByte(0x02)
	appendULEB128(&expSec, 0)
	writeString(&expSec, "attack")
	expSec.WriteByte(0x00)
	appendULEB128(&expSec, 0)
	writeSection(&mod, 7, expSec.Bytes())

	var body bytes.Buffer
	appendULEB128(&body, 0)
	body.WriteByte(0x41)
	appendSLEB128(&body, pages)
	body.Write([]byte{0x40, 0x00})
	body.WriteByte(0x0b)

	var codeSec bytes.Buffer
	appendULEB128(&codeSec, 1)
	appendULEB128(&codeSec, uint32(body.Len()))
	codeSec.Write(body.Bytes())
	writeSection(&mod, 10, codeSec.Bytes())

	return mod.Bytes()
}

func buildInfiniteLoopWasm() []byte {
	var mod bytes.Buffer
	mod.Write([]byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00})

	var typeSec bytes.Buffer
	appendULEB128(&typeSec, 1)
	typeSec.Write(encodeFuncType(funcSig{params: []byte{wasmI32, wasmI32}, results: []byte{wasmI32}}))
	writeSection(&mod, 1, typeSec.Bytes())

	var funcSec bytes.Buffer
	appendULEB128(&funcSec, 1)
	appendULEB128(&funcSec, 0)
	writeSection(&mod, 3, funcSec.Bytes())

	var memSec bytes.Buffer
	appendULEB128(&memSec, 1)
	memSec.WriteByte(0x01)
	appendULEB128(&memSec, 1)
	appendULEB128(&memSec, 4)
	writeSection(&mod, 5, memSec.Bytes())

	var expSec bytes.Buffer
	appendULEB128(&expSec, 2)
	writeString(&expSec, "memory")
	expSec.WriteByte(0x02)
	appendULEB128(&expSec, 0)
	writeString(&expSec, "eval")
	expSec.WriteByte(0x00)
	appendULEB128(&expSec, 0)
	writeSection(&mod, 7, expSec.Bytes())

	var body bytes.Buffer
	appendULEB128(&body, 0)
	body.Write([]byte{0x03, 0x40, 0x0c, 0x00, 0x0b})
	body.WriteByte(0x41)
	appendSLEB128(&body, 0)
	body.WriteByte(0x0b)

	var codeSec bytes.Buffer
	appendULEB128(&codeSec, 1)
	appendULEB128(&codeSec, uint32(body.Len()))
	codeSec.Write(body.Bytes())
	writeSection(&mod, 10, codeSec.Bytes())

	return mod.Bytes()
}

func TestGuardrailWasmDetectsTraversalAndAllowsBenign(t *testing.T) {
	ctx := context.Background()
	ev, err := NewEvaluator(ctx, nil)
	if err != nil {
		t.Fatalf("NewEvaluator: %v", err)
	}
	defer ev.Close(ctx)

	resAllow, err := ev.Evaluate(ctx, []byte(`{"tool":"read_file","arguments":{"path":"docs/README.md"}}`))
	if err != nil {
		t.Fatalf("Evaluate benign: %v", err)
	}
	if resAllow.Blocked {
		t.Fatalf("expected benign payload ALLOWED, got BLOCKED")
	}

	resBlock, err := ev.Evaluate(ctx, []byte(`{"tool":"read_file","arguments":{"path":"../../etc/passwd"}}`))
	if err != nil {
		t.Fatalf("Evaluate attack: %v", err)
	}
	if !resBlock.Blocked {
		t.Fatalf("expected traversal payload BLOCKED, got ALLOWED")
	}
}

func TestAdversarialIsolation_BlocksHostFilesystemAccess(t *testing.T) {
	ctx := context.Background()

	canaryPath := filepath.Join(t.TempDir(), "host_secret.txt")
	if err := os.WriteFile(canaryPath, []byte("SECRET_HOST_DATA_DO_NOT_LEAK"), 0600); err != nil {
		t.Fatalf("write canary: %v", err)
	}

	var args bytes.Buffer
	args.WriteByte(0x41)
	appendSLEB128(&args, 3)
	args.WriteByte(0x41)
	appendSLEB128(&args, 128)
	fsGuest := buildAdversarialWASIImportModule(
		"wasi_snapshot_preview1",
		"fd_prestat_get",
		funcSig{params: []byte{wasmI32, wasmI32}, results: []byte{wasmI32}},
		args.Bytes(),
		nil,
	)

	if _, err := NewEvaluator(ctx, fsGuest); err == nil {
		t.Fatalf("default zero-capability sandbox MUST reject WASI host-fs import at instantiation")
	}

	rt, err := NewHardenedWASIRuntime(ctx)
	if err != nil {
		t.Fatalf("NewHardenedWASIRuntime: %v", err)
	}
	defer rt.Close(ctx)

	mod, err := rt.InstantiateWithConfig(ctx, fsGuest, wazero.NewModuleConfig().WithName("adv-fs"))
	if err != nil {
		t.Fatalf("instantiate hardened WASI guest: %v", err)
	}
	res, err := mod.ExportedFunction("attack").Call(ctx)
	if err != nil {
		t.Fatalf("call attack: %v", err)
	}
	errno := uint32(res[0])
	if errno != 8 {
		t.Fatalf("expected WASI EBADF (8) when reading unmounted host FS fd=3, got errno=%d", errno)
	}
	t.Logf("PASS [Host FS Isolation]: default sandbox rejected import; hardened WASI returned EBADF (%d)", errno)
}

func TestAdversarialIsolation_BlocksHostEnvVarExfiltration(t *testing.T) {
	ctx := context.Background()
	t.Setenv("OPENAI_API_KEY", "sk-live-canary-999999")
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-canary-888888")

	var args bytes.Buffer
	args.WriteByte(0x41)
	appendSLEB128(&args, 16)
	args.WriteByte(0x41)
	appendSLEB128(&args, 20)
	envGuest := buildAdversarialWASIImportModule(
		"wasi_snapshot_preview1",
		"environ_sizes_get",
		funcSig{params: []byte{wasmI32, wasmI32}, results: []byte{wasmI32}},
		args.Bytes(),
		nil,
	)

	if _, err := NewEvaluator(ctx, envGuest); err == nil {
		t.Fatalf("default zero-capability sandbox MUST reject WASI environ import")
	}

	rt, err := NewHardenedWASIRuntime(ctx)
	if err != nil {
		t.Fatalf("NewHardenedWASIRuntime: %v", err)
	}
	defer rt.Close(ctx)

	mod, err := rt.InstantiateWithConfig(ctx, envGuest, wazero.NewModuleConfig().WithName("adv-env"))
	if err != nil {
		t.Fatalf("instantiate hardened WASI guest: %v", err)
	}
	res, err := mod.ExportedFunction("attack").Call(ctx)
	if err != nil {
		t.Fatalf("call attack: %v", err)
	}
	if res[0] != 0 {
		t.Fatalf("environ_sizes_get returned unexpected errno=%d", res[0])
	}
	count, ok1 := mod.Memory().ReadUint32Le(16)
	bufSize, ok2 := mod.Memory().ReadUint32Le(20)
	if !ok1 || !ok2 {
		t.Fatalf("failed reading wasm memory")
	}
	if count != 0 || bufSize != 0 {
		t.Fatalf("HOST ENV LEAK DETECTED: guest observed count=%d bufSize=%d (want 0, 0)", count, bufSize)
	}
	t.Logf("PASS [Env-Var Isolation]: host OPENAI_API_KEY & ANTHROPIC_API_KEY invisible to guest (count=%d, bufSize=%d)", count, bufSize)
}

func TestAdversarialIsolation_BlocksOutboundNetworkAndSockets(t *testing.T) {
	ctx := context.Background()

	var sockArgs bytes.Buffer
	sockArgs.WriteByte(0x41)
	appendSLEB128(&sockArgs, 3)
	sockArgs.WriteByte(0x41)
	appendSLEB128(&sockArgs, 0)
	sockArgs.WriteByte(0x41)
	appendSLEB128(&sockArgs, 64)
	sockGuest := buildAdversarialWASIImportModule(
		"wasi_snapshot_preview1",
		"sock_accept",
		funcSig{params: []byte{wasmI32, wasmI32, wasmI32}, results: []byte{wasmI32}},
		sockArgs.Bytes(),
		nil,
	)

	if _, err := NewEvaluator(ctx, sockGuest); err == nil {
		t.Fatalf("default zero-capability sandbox MUST reject WASI socket import")
	}

	var netArgs bytes.Buffer
	netArgs.WriteByte(0x41)
	appendSLEB128(&netArgs, 0)
	customNetGuest := buildAdversarialWASIImportModule(
		"env",
		"tcp_connect",
		funcSig{params: []byte{wasmI32}, results: []byte{wasmI32}},
		netArgs.Bytes(),
		nil,
	)
	if _, err := NewEvaluator(ctx, customNetGuest); err == nil {
		t.Fatalf("default zero-capability sandbox MUST reject arbitrary host socket import")
	}

	rt, err := NewHardenedWASIRuntime(ctx)
	if err != nil {
		t.Fatalf("NewHardenedWASIRuntime: %v", err)
	}
	defer rt.Close(ctx)

	mod, err := rt.InstantiateWithConfig(ctx, sockGuest, wazero.NewModuleConfig().WithName("adv-sock"))
	if err != nil {
		t.Fatalf("instantiate hardened WASI guest: %v", err)
	}
	res, err := mod.ExportedFunction("attack").Call(ctx)
	if err != nil {
		t.Fatalf("call sock_accept: %v", err)
	}
	errno := uint32(res[0])
	if errno == 0 {
		t.Fatalf("expected non-zero WASI error on sock_accept, got 0")
	}
	t.Logf("PASS [Network Isolation]: default sandbox rejected socket imports; hardened WASI returned errno=%d", errno)
}

func TestAdversarialIsolation_EnforcesMemoryLimitAndLoopTimeout(t *testing.T) {
	ctx := context.Background()

	rtCfg := wazero.NewRuntimeConfig().
		WithMemoryLimitPages(DefaultMemoryLimitPages).
		WithCloseOnContextDone(true)
	rt := wazero.NewRuntimeWithConfig(ctx, rtCfg)
	defer rt.Close(ctx)

	memGuest := buildMemoryGrowAttackWasm(10)
	mod, err := rt.InstantiateWithConfig(ctx, memGuest, wazero.NewModuleConfig().WithName("adv-oom"))
	if err != nil {
		t.Fatalf("instantiate mem guest: %v", err)
	}
	res, err := mod.ExportedFunction("attack").Call(ctx)
	if err != nil {
		t.Fatalf("call memory.grow: %v", err)
	}
	if int32(res[0]) != -1 {
		t.Fatalf("expected memory.grow(10) past 4-page limit to return -1, got %d", int32(res[0]))
	}
	t.Logf("PASS [Memory Cap]: memory.grow(10) denied with -1 under 256 KiB page cap")

	loopEv, err := NewEvaluator(ctx, buildInfiniteLoopWasm())
	if err != nil {
		t.Fatalf("NewEvaluator(loop): %v", err)
	}
	defer loopEv.Close(ctx)
	loopEv.timeout = 15 * time.Millisecond

	start := time.Now()
	evalRes, evalErr := loopEv.Evaluate(ctx, []byte("ping"))
	elapsed := time.Since(start)
	if evalErr == nil || !evalRes.Blocked {
		t.Fatalf("expected fail-closed timeout error on infinite loop guest, got res=%+v err=%v", evalRes, evalErr)
	}
	t.Logf("PASS [CPU/Loop Kill]: infinite-loop guest terminated fail-closed in %v (%v)", elapsed, evalErr)
}
