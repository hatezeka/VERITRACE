import { describe, expect, it } from 'vitest';
import noModel from './__contract__/f02/rag_no_model.json';
import extractive from './__contract__/f02/rag_extractive.json';
import ml from './__contract__/f02/ml_synthetic_integrity_failed.json';
import { decode, DecodeError } from './decode';
import { AiProjection, RUNTIME, aiView } from './f02';
import { ROUTES } from './endpoints';
import { INVENTORY } from '../domain/inventory';

describe('F02 AI projection (prepared, not connected)', () => {
  it('decodes projections produced by F02 code (fa9b4ca) and keeps runtime classes distinct', () => {
    const a = aiView(decode(AiProjection, noModel));
    expect(a.unavailable).toBe(true);
    expect(a.runtime.modelRan).toBe(false);
    expect(a.banners).toContain('No AI model ran for this result.');
    const b = aiView(decode(AiProjection, extractive));
    expect(b.runtime.label).toMatch(/not LLM output/);
    const c = aiView(decode(AiProjection, ml));
    expect(c.runtime.modelRan).toBe(true);
    expect(c.banners).toContain('Model trained on synthetic data - laboratory qualification only.');
    expect(c.provisional).toBe(true);
    expect(c.confidenceText).toMatch(/calibrated/);
  });
  it('no runtime class uses the verified tone', () => {
    for (const r of Object.values(RUNTIME)) expect(r.tone).not.toBe('verified');
  });
  it('rejects a wrong schema or unknown runtime label', () => {
    expect(() => decode(AiProjection, { ...noModel, schema: 'veritrace.f02.ai_projection.v2' })).toThrow(DecodeError);
    expect(() => decode(AiProjection, { ...noModel, runtimeLabel: 'GPT' })).toThrow(DecodeError);
  });
  it('no AI route is bound and DASH-08 stays BACKEND_UNAVAILABLE (no fabricated backend)', () => {
    expect(ROUTES.some((r) => r.path.startsWith('/ai/'))).toBe(false);
    expect(INVENTORY.find((s) => s.id === 'DASH-08')!.integration).toBe('BACKEND_UNAVAILABLE');
  });
});
