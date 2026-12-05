package sandbox

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
)

const (
	DefaultMemoryLimitPages uint32 = 4
	DefaultEvalTimeout             = 25 * time.Millisecond
	DefaultInputOffset      uint32 = 1024
)

type EvalResult struct {
	Blocked  bool
	ExitCode uint32
	Duration time.Duration
}

type Evaluator struct {
	mu       sync.Mutex
	rt       wazero.Runtime
	compiled wazero.CompiledModule
	mod      api.Module
	evalFn   api.Function
	timeout  time.Duration
}

func NewEvaluator(ctx context.Context, wasmBytes []byte) (*Evaluator, error) {
	if len(wasmBytes) == 0 {
		wasmBytes = GuardrailModuleWasm()
	}

	rtCfg := wazero.NewRuntimeConfig().
		WithMemoryLimitPages(DefaultMemoryLimitPages).
		WithCloseOnContextDone(true)

	rt := wazero.NewRuntimeWithConfig(ctx, rtCfg)

	compiled, err := rt.CompileModule(ctx, wasmBytes)
	if err != nil {
		_ = rt.Close(ctx)
		return nil, fmt.Errorf("compile wasm guardrail: %w", err)
	}

	modCfg := wazero.NewModuleConfig().WithName("rcf-guardrail-guest")
	mod, err := rt.InstantiateModule(ctx, compiled, modCfg)
	if err != nil {
		_ = rt.Close(ctx)
		return nil, fmt.Errorf("instantiate wasm guardrail (fail-closed zero host capabilities): %w", err)
	}

	evalFn := mod.ExportedFunction("eval")
	if evalFn == nil {
		_ = rt.Close(ctx)
		return nil, errors.New("wasm module missing exported eval(ptr, len) function")
	}
	if mod.Memory() == nil {
		_ = rt.Close(ctx)
		return nil, errors.New("wasm module missing exported linear memory")
	}

	return &Evaluator{
		rt:       rt,
		compiled: compiled,
		mod:      mod,
		evalFn:   evalFn,
		timeout:  DefaultEvalTimeout,
	}, nil
}

func (e *Evaluator) Evaluate(ctx context.Context, payload []byte) (EvalResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	callCtx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()

	mem := e.mod.Memory()
	maxPayload := int(mem.Size()) - int(DefaultInputOffset)
	if len(payload) > maxPayload {
		return EvalResult{Blocked: true}, fmt.Errorf("payload length %d exceeds sandbox buffer %d (fail-closed)", len(payload), maxPayload)
	}

	if !mem.Write(DefaultInputOffset, payload) {
		return EvalResult{Blocked: true}, errors.New("failed to write payload into wasm linear memory")
	}

	start := time.Now()
	res, err := e.evalFn.Call(callCtx, uint64(DefaultInputOffset), uint64(len(payload)))
	dur := time.Since(start)
	if err != nil {
		return EvalResult{Blocked: true, Duration: dur}, fmt.Errorf("wasm eval failed (fail-closed): %w", err)
	}
	if len(res) == 0 {
		return EvalResult{Blocked: true, Duration: dur}, errors.New("wasm eval returned no result")
	}
	code := uint32(res[0])
	return EvalResult{
		Blocked:  code != 0,
		ExitCode: code,
		Duration: dur,
	}, nil
}

func (e *Evaluator) Close(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.rt != nil {
		return e.rt.Close(ctx)
	}
	return nil
}

func NewHardenedWASIRuntime(ctx context.Context) (wazero.Runtime, error) {
	rtCfg := wazero.NewRuntimeConfig().
		WithMemoryLimitPages(DefaultMemoryLimitPages).
		WithCloseOnContextDone(true)
	rt := wazero.NewRuntimeWithConfig(ctx, rtCfg)
	if _, err := wasi_snapshot_preview1.Instantiate(ctx, rt); err != nil {
		_ = rt.Close(ctx)
		return nil, err
	}
	return rt, nil
}
