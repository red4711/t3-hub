import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  DEFAULT_TIER_MATRIX,
  classifyAccessDrift,
  computeEffectiveEdgeExpiryMs,
  isEdgeDueForProactiveRenewal,
  isEnvironmentVersionAllowed,
  resolveDesiredAccess,
} from '../src/mesh/policy.ts';

describe('mesh-policy: Trust-Tier matrix, downgrade-only drift, fenced===0 guard, and version gate', () => {
  it('enforces the SPEC v2 default Trust-Tier access matrix', () => {
    const core = { id: 'c', trust_tier: 'core' as const, mesh_enabled: 1, status: 'active' as const };
    const ws1 = { id: 'w1', trust_tier: 'workstation' as const, mesh_enabled: 1, status: 'active' as const };
    const ws2 = { id: 'w2', trust_tier: 'workstation' as const, mesh_enabled: 1, status: 'active' as const };
    const worker = { id: 'wk', trust_tier: 'worker' as const, mesh_enabled: 1, status: 'active' as const };
    const sandbox = { id: 'sb', trust_tier: 'sandbox' as const, mesh_enabled: 1, status: 'active' as const };

    // core -> * = full-access
    assert.equal(resolveDesiredAccess(core, ws1, DEFAULT_TIER_MATRIX, null), 'full-access');
    assert.equal(resolveDesiredAccess(core, worker, DEFAULT_TIER_MATRIX, null), 'full-access');
    assert.equal(resolveDesiredAccess(core, sandbox, DEFAULT_TIER_MATRIX, null), 'full-access');

    // workstation -> core = approval-required; workstation <-> workstation = auto; workstation -> worker = auto
    assert.equal(resolveDesiredAccess(ws1, core, DEFAULT_TIER_MATRIX, null), 'approval-required');
    assert.equal(resolveDesiredAccess(ws1, ws2, DEFAULT_TIER_MATRIX, null), 'auto');
    assert.equal(resolveDesiredAccess(ws1, worker, DEFAULT_TIER_MATRIX, null), 'auto');

    // worker -> * = none (strict inbound-only)
    assert.equal(resolveDesiredAccess(worker, core, DEFAULT_TIER_MATRIX, null), 'none');
    assert.equal(resolveDesiredAccess(worker, ws1, DEFAULT_TIER_MATRIX, null), 'none');
    assert.equal(resolveDesiredAccess(worker, sandbox, DEFAULT_TIER_MATRIX, null), 'none');

    // sandbox -> core/workstation/worker = none
    assert.equal(resolveDesiredAccess(sandbox, core, DEFAULT_TIER_MATRIX, null), 'none');
    assert.equal(resolveDesiredAccess(sandbox, ws1, DEFAULT_TIER_MATRIX, null), 'none');
    assert.equal(resolveDesiredAccess(sandbox, worker, DEFAULT_TIER_MATRIX, null), 'none');

    // Quarantined or mesh_enabled=0 always resolves to none regardless of override
    const quarantined = { ...ws1, status: 'quarantined' as const };
    assert.equal(
      resolveDesiredAccess(core, quarantined, DEFAULT_TIER_MATRIX, { access_override: 'full-access' }),
      'none',
    );
  });

  it('enforces downgrade-only auto-access convergence unless explicitly owner-approved', () => {
    assert.equal(classifyAccessDrift('auto', null), 'missing');
    assert.equal(classifyAccessDrift('none', 'auto'), 'remove');
    assert.equal(classifyAccessDrift('auto', 'auto'), 'match');
    assert.equal(classifyAccessDrift('auto', 'full-access'), 'downgrade');
    assert.equal(classifyAccessDrift('approval-required', 'auto'), 'downgrade');

    // Upgrades wait for explicit owner approval
    assert.equal(classifyAccessDrift('full-access', 'auto'), 'upgrade_wait');
    assert.equal(classifyAccessDrift('auto', 'approval-required'), 'upgrade_wait');

    // Explicit owner-approved override permits upgrade
    assert.equal(
      classifyAccessDrift('full-access', 'auto', { explicitOverrideApproved: true }),
      'upgrade_approved',
    );
  });

  it('handles fenced === 0 rows where expiresAt echoes linkedAt without infinite re-link loops', () => {
    const now = Date.parse('2026-12-25T12:00:00.000Z');
    const freshUnfenced = {
      environmentId: 'env-b',
      label: 'B',
      urls: ['https://b.example.ts.net'],
      access: 'auto',
      linkedAt: '2026-12-25T11:55:00.000Z',
      expiresAt: '2026-12-25T11:55:00.000Z',
      fenced: 0,
    };

    const effective = computeEffectiveEdgeExpiryMs(freshUnfenced);
    assert.ok(effective !== null && effective > now + 29 * 86400_000);
    assert.equal(isEdgeDueForProactiveRenewal(freshUnfenced, now), false);

    // 25 days later (> 23d idle -> < 7d left) -> due for renewal
    const oldUnfenced = {
      ...freshUnfenced,
      linkedAt: '2026-11-30T11:55:00.000Z',
      expiresAt: '2026-11-30T11:55:00.000Z',
    };
    assert.equal(isEdgeDueForProactiveRenewal(oldUnfenced, now), true);

    // Normal fenced link with 4 days remaining -> due for renewal
    const expiringFenced = {
      ...freshUnfenced,
      fenced: 1,
      expiresAt: '2026-12-29T12:00:00.000Z',
    };
    assert.equal(isEdgeDueForProactiveRenewal(expiringFenced, now), true);
  });

  it('enforces version allowlist for observe_only safety gate', () => {
    assert.equal(
      isEnvironmentVersionAllowed({ server_version: '0.1.15', orchestration_proto: 2 }, ['0.1.15']),
      true,
    );
    assert.equal(
      isEnvironmentVersionAllowed({ server_version: '0.1.16', orchestration_proto: 2 }, ['0.1.15']),
      false,
    );
    assert.equal(
      isEnvironmentVersionAllowed({ server_version: '0.1.15', orchestration_proto: 3 }, ['0.1.15']),
      false,
    );
  });
});
