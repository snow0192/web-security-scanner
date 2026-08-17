import { describe, expect, it } from 'vitest';

import { computeScore, riskForScore } from '../../src/scoring/score.js';
import type { Finding } from '../../src/types/scanner.js';

function finding(overrides: Partial<Finding>): Finding {
  return {
    id: 'test-finding',
    title: 'Test',
    severity: 'LOW',
    category: 'headers',
    description: 'desc',
    evidence: 'evidence',
    recommendation: 'fix it',
    confidence: 100,
    ...overrides,
  };
}

describe('computeScore', () => {
  it('returns 100 for no findings', () => {
    const { score, risk } = computeScore([]);
    expect(score).toBe(100);
    expect(risk).toBe('EXCELLENT');
  });

  it('deducts for a single LOW finding', () => {
    const { score } = computeScore([finding({ severity: 'LOW' })]);
    expect(score).toBe(95);
  });

  it('deducts for a single MEDIUM finding', () => {
    const { score } = computeScore([finding({ severity: 'MEDIUM' })]);
    expect(score).toBe(88);
  });

  it('deducts for a single HIGH finding', () => {
    const { score } = computeScore([finding({ severity: 'HIGH' })]);
    expect(score).toBe(75);
  });

  it('deducts for a single CRITICAL finding', () => {
    const { score } = computeScore([finding({ severity: 'CRITICAL' })]);
    expect(score).toBe(60);
  });

  it('stacks multiple findings', () => {
    const findings = [
      finding({ severity: 'CRITICAL' }),
      finding({ severity: 'HIGH' }),
      finding({ severity: 'MEDIUM' }),
      finding({ severity: 'LOW' }),
      finding({ severity: 'INFO' }),
    ];
    const { score } = computeScore(findings);
    expect(score).toBeLessThan(60);
  });

  it('never goes below zero', () => {
    const findings = Array.from({ length: 10 }, () => finding({ severity: 'CRITICAL' }));
    const { score } = computeScore(findings);
    expect(score).toBe(0);
  });

  it('scales with confidence', () => {
    const full = computeScore([finding({ severity: 'HIGH', confidence: 100 })]);
    const half = computeScore([finding({ severity: 'HIGH', confidence: 50 })]);
    expect(full.score).toBeLessThan(half.score);
  });

  it('scales with category impact', () => {
    const tls = computeScore([finding({ severity: 'HIGH', category: 'tls' })]);
    const disclosure = computeScore([finding({ severity: 'HIGH', category: 'disclosure' })]);
    expect(tls.score).toBeLessThan(disclosure.score);
  });

  it('ignores INFO findings for the score', () => {
    const { score } = computeScore([finding({ severity: 'INFO' })]);
    expect(score).toBe(99);
  });

  it('clamps confidence outside 0-100', () => {
    const negative = computeScore([finding({ severity: 'HIGH', confidence: -10 })]);
    const over = computeScore([finding({ severity: 'HIGH', confidence: 150 })]);
    expect(negative.score).toBeGreaterThan(over.score);
  });
});

describe('riskForScore', () => {
  it('maps EXCELLENT band', () => {
    expect(riskForScore(90)).toBe('EXCELLENT');
    expect(riskForScore(100)).toBe('EXCELLENT');
  });

  it('maps GOOD band', () => {
    expect(riskForScore(89)).toBe('GOOD');
    expect(riskForScore(75)).toBe('GOOD');
  });

  it('maps FAIR band', () => {
    expect(riskForScore(74)).toBe('FAIR');
    expect(riskForScore(60)).toBe('FAIR');
  });

  it('maps WEAK band', () => {
    expect(riskForScore(59)).toBe('WEAK');
    expect(riskForScore(40)).toBe('WEAK');
  });

  it('maps CRITICAL band', () => {
    expect(riskForScore(39)).toBe('CRITICAL');
    expect(riskForScore(0)).toBe('CRITICAL');
  });
});
