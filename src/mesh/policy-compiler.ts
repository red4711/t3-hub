import crypto from 'node:crypto';
import type {
  DeviceEnvLinkRecord,
  DevicePolicyPreset,
  DeviceRecord,
  DeviceSurface,
  EnvironmentRecord,
  FanoutMode,
  MeshEdgeOverrideSource,
  MeshEdgePolicyRecord,
  MeshEdgeStateRecord,
  OnboardDefaultPolicy,
  OnboardSurfacePolicy,
  PeerAccessLevel,
  ReconcileFrozenState,
  ScopeProfile,
  TrustTier,
} from '../db.ts';
import type { ActorKind } from '../ops/types.ts';
import { HuJsonSyntaxError, MAX_POLICY_BYTES, parseHuJson } from './hujson.ts';
import {
  ACCESS_RANK,
  cloneDefaultTierMatrix,
  isValidPeerAccessLevel,
  TRUST_TIERS,
  type TierAccessMatrix,
} from './policy.ts';

export const POLICY_SCHEMA_VERSION = 1;
export const MAX_POLICY_RULES = 512;
export const MAX_POLICY_TESTS = 256;
export const MAX_TAGS_PER_ENV = 32;
export const ENV_TAG_RE = /^tag:[a-z0-9][a-z0-9._/-]{0,62}$/;
const DEVICE_ATOM_RE = /^device:[0-9a-f]{4}$/i;
const ENV_ID_ATOM_RE = /^id:[A-Za-z0-9._-]{1,128}$/;

export const ENV_POLICY_PRESETS = [
  'tier-default',
  'grants-only',
  'hub-and-spoke',
  'same-tag',
  'trusted-only',
  'inbound-only',
  'isolated',
] as const;

export type EnvPolicyPreset = (typeof ENV_POLICY_PRESETS)[number];

export const DEVICE_POLICY_PRESETS = [
  'all-enrolled',
  'trusted-only',
  'core-only',
  'manual',
  'isolated',
  'custom',
] as const;

export const CLIENT_PROFILE_RANK: Readonly<Record<ClientProfileSpec, number>> = {
  none: 0,
  'read-only': 1,
  operate: 2,
  full: 3,
};

export type ClientProfileSpec = 'none' | ScopeProfile;
export type PolicyAccessSpec = PeerAccessLevel | 'tier-default';

export interface SelectorObject {
  match?: string[];
  matchAll?: string[];
  exclude?: string[];
}

export interface DirectionalRule {
  match?: string[];
  matchAll?: string[];
  exclude?: string[];
  access: PolicyAccessSpec;
  comment?: string;
}

export interface ClientConsentRule {
  from: SelectorObject;
  maxProfile: ClientProfileSpec;
}

export interface ClientConsentConfig {
  allowClients: boolean;
  defaultMaxProfile?: ClientProfileSpec;
  rules?: ClientConsentRule[];
}

export interface NodePolicyConfig {
  preset?: EnvPolicyPreset;
  allowGlobalGrants?: boolean;
  outbound?: DirectionalRule[];
  inbound?: DirectionalRule[];
  extraOutbound?: DirectionalRule[];
  extraInbound?: DirectionalRule[];
  clientConsent?: ClientConsentConfig;
}

export interface DevicePolicyConfig {
  preset?: DevicePolicyPreset;
  targets?: SelectorObject;
  scopeProfile?: ScopeProfile;
  fanoutMode?: FanoutMode;
  requireApproval?: SelectorObject | null;
  requireApprovalForFull?: SelectorObject | null;
}

export interface GlobalGrantRule {
  id?: string;
  from: SelectorObject;
  to: SelectorObject;
  access: PolicyAccessSpec;
  bidirectional?: boolean;
  comment?: string;
}

export interface GlobalDenyRule {
  id?: string;
  from: SelectorObject;
  to: SelectorObject;
  reason?: string;
}

export interface SurfaceDefaultPolicy {
  preset: DevicePolicyPreset;
  scopeProfile: ScopeProfile;
  targets?: SelectorObject;
  includeObserveOnly?: boolean;
}

export interface MeshPolicyDocument {
  schemaVersion: 1;
  defaults: {
    environment: {
      preset: EnvPolicyPreset;
      tierMatrix: TierAccessMatrix;
      clientConsent?: ClientConsentConfig;
    };
    clientDevice: {
      fanoutMode: FanoutMode;
      requireApproval?: SelectorObject | null;
      requireApprovalForFull?: SelectorObject | null;
      surfaces: Record<DeviceSurface, SurfaceDefaultPolicy>;
    };
  };
  nodes: Record<string, NodePolicyConfig>;
  devices: Record<string, DevicePolicyConfig>;
  grants: GlobalGrantRule[];
  denies: GlobalDenyRule[];
  tests?: unknown[];
}

export interface PolicyValidationIssue {
  code: string;
  pointer: string;
  message: string;
  line?: number;
  col?: number;
}

export class PolicyValidationError extends Error {
  public readonly code: string;
  public readonly issues: PolicyValidationIssue[];

  constructor(issues: PolicyValidationIssue[], primaryCode?: string) {
    const first = issues[0];
    super(first ? `${first.pointer}: ${first.message}` : 'Invalid policy document');
    this.name = 'PolicyValidationError';
    this.code = primaryCode ?? first?.code ?? 'invalid_policy';
    this.issues = issues;
  }
}

export interface EnvPresetMetadata {
  name: EnvPolicyPreset;
  description: string;
  allowGlobalGrants: boolean;
  outbound: DirectionalRule[];
  inbound: DirectionalRule[];
  clientConsent: 'tier-default' | ClientConsentConfig;
}

export const ENV_PRESET_DEFINITIONS: Readonly<Record<EnvPolicyPreset, EnvPresetMetadata>> = {
  'tier-default': {
    name: 'tier-default',
    description: 'Trust-tier default matrix for all peers; global grants permitted.',
    allowGlobalGrants: true,
    outbound: [{ match: ['*'], access: 'tier-default' }],
    inbound: [{ match: ['*'], access: 'tier-default' }],
    clientConsent: 'tier-default',
  },
  'grants-only': {
    name: 'grants-only',
    description: 'Zero default peer edges; only explicit global grants or extra rules connect.',
    allowGlobalGrants: true,
    outbound: [],
    inbound: [],
    clientConsent: 'tier-default',
  },
  'hub-and-spoke': {
    name: 'hub-and-spoke',
    description: 'Communicates only with core hosts (tier:core); global grants disabled.',
    allowGlobalGrants: false,
    outbound: [{ match: ['tier:core'], access: 'tier-default' }],
    inbound: [{ match: ['tier:core'], access: 'tier-default' }],
    clientConsent: 'tier-default',
  },
  'same-tag': {
    name: 'same-tag',
    description: 'Communicates only with peers sharing at least one owner-assigned tag; global grants disabled.',
    allowGlobalGrants: false,
    outbound: [{ match: ['same-tag'], access: 'tier-default' }],
    inbound: [{ match: ['same-tag'], access: 'tier-default' }],
    clientConsent: 'tier-default',
  },
  'trusted-only': {
    name: 'trusted-only',
    description: 'Communicates only with core and workstation hosts; global grants disabled.',
    allowGlobalGrants: false,
    outbound: [{ match: ['tier:core', 'tier:workstation'], access: 'tier-default' }],
    inbound: [{ match: ['tier:core', 'tier:workstation'], access: 'tier-default' }],
    clientConsent: 'tier-default',
  },
  'inbound-only': {
    name: 'inbound-only',
    description: 'Zero outbound edges; accepts core (full-access) and workstation (auto) inbound; blocks human clients.',
    allowGlobalGrants: false,
    outbound: [],
    inbound: [
      { match: ['tier:core'], access: 'full-access' },
      { match: ['tier:workstation'], access: 'auto' },
    ],
    clientConsent: { allowClients: false, defaultMaxProfile: 'none' },
  },
  isolated: {
    name: 'isolated',
    description: 'Zero outbound edges, zero inbound edges, global grants disabled, human clients blocked.',
    allowGlobalGrants: false,
    outbound: [],
    inbound: [],
    clientConsent: { allowClients: false, defaultMaxProfile: 'none' },
  },
};

export interface DevicePresetMetadata {
  name: DevicePolicyPreset;
  description: string;
}

export const DEVICE_PRESET_DEFINITIONS: Readonly<Record<DevicePolicyPreset, DevicePresetMetadata>> = {
  'all-enrolled': {
    name: 'all-enrolled',
    description: 'Active persistent core and workstation hosts (excludes worker/sandbox/ephemeral).',
  },
  'trusted-only': {
    name: 'trusted-only',
    description: 'Active persistent tier:core and tier:workstation hosts.',
  },
  'core-only': {
    name: 'core-only',
    description: 'Active persistent tier:core hosts only.',
  },
  manual: {
    name: 'manual',
    description: 'Zero automatic fan-out; only explicitly selected hosts.',
  },
  isolated: {
    name: 'isolated',
    description: 'Zero environments (revokes all active links).',
  },
  custom: {
    name: 'custom',
    description: 'Custom flat selector (match / matchAll / exclude).',
  },
};

const VALID_ENV_PRESET_SET = new Set<string>(ENV_POLICY_PRESETS);
const VALID_DEVICE_PRESET_SET = new Set<string>(DEVICE_POLICY_PRESETS);
const VALID_FANOUT_MODES = new Set<string>(['continuous', 'snapshot', 'manual']);
const VALID_SURFACES: readonly DeviceSurface[] = ['mobile', 'desktop', 'browser'];
const VALID_PROFILES = new Set<string>(['read-only', 'operate', 'full']);
const VALID_CLIENT_PROFILES = new Set<string>(['none', 'read-only', 'operate', 'full']);
const VALID_SELECTOR_TRANSPORTS = new Set<string>([
  'tailnet',
  'lan-https',
  'public-https',
  't3-relay',
]);
const VALID_KINDS = new Set<string>(['persistent', 'ephemeral']);
const FORBIDDEN_ATOM_PREFIXES: ReadonlyArray<{ prefix: string; reason: string }> = [
  {
    prefix: 'zone:',
    reason: 'zone: selectors are forbidden because egressZones is agent-mutable transport routing',
  },
  {
    prefix: 'label:',
    reason: 'label: selectors are forbidden because environment labels are mutable; use id: or owner-assigned tag:',
  },
  {
    prefix: 'os:',
    reason: 'os: selectors are forbidden because host OS metadata is self-reported by the host',
  },
  {
    prefix: 'cap:',
    reason: 'cap: selectors are forbidden because host capabilities are self-reported',
  },
  {
    prefix: 'capability:',
    reason: 'capability: selectors are forbidden because host capabilities are self-reported',
  },
];

export function isValidEnvTag(tag: unknown): tag is string {
  return typeof tag === 'string' && ENV_TAG_RE.test(tag);
}

export function validateEnvTagsList(raw: unknown): string[] {
  if (!Array.isArray(raw)) {
    throw new PolicyValidationError([
      { code: 'invalid_tags', pointer: '#/tags', message: 'tags must be an array of tag:* strings' },
    ]);
  }
  const seen = new Set<string>();
  const out: string[] = [];
  for (let i = 0; i < raw.length; i += 1) {
    const item = raw[i];
    if (typeof item !== 'string' || !ENV_TAG_RE.test(item)) {
      throw new PolicyValidationError([
        {
          code: 'invalid_tag',
          pointer: `#/tags/${i}`,
          message: `Tag "${String(item)}" must match ^tag:[a-z0-9][a-z0-9._/-]{0,62}$`,
        },
      ]);
    }
    if (!seen.has(item)) {
      seen.add(item);
      out.push(item);
    }
  }
  if (out.length > MAX_TAGS_PER_ENV) {
    throw new PolicyValidationError([
      {
        code: 'too_many_tags',
        pointer: '#/tags',
        message: `Maximum ${MAX_TAGS_PER_ENV} tags allowed per environment (got ${out.length})`,
      },
    ]);
  }
  out.sort();
  return out;
}

function validateEnvSelectorAtom(
  atom: unknown,
  pointer: string,
  allowRelational: boolean,
  issues: PolicyValidationIssue[],
): string | null {
  if (typeof atom !== 'string' || atom.trim().length === 0) {
    issues.push({
      code: 'invalid_selector_atom',
      pointer,
      message: 'Selector atom must be a non-empty string',
    });
    return null;
  }
  const clean = atom.trim();

  for (const forb of FORBIDDEN_ATOM_PREFIXES) {
    if (clean.toLowerCase().startsWith(forb.prefix)) {
      issues.push({
        code: 'selector_forbidden_atom',
        pointer,
        message: forb.reason,
      });
      return null;
    }
  }

  if (clean === '*') return '*';

  if (clean === 'same-tag') {
    if (!allowRelational) {
      issues.push({
        code: 'invalid_selector_atom',
        pointer,
        message: 'same-tag selector is only valid in pairwise environment-to-environment rules',
      });
      return null;
    }
    return 'same-tag';
  }

  if (clean.startsWith('id:')) {
    if (!ENV_ID_ATOM_RE.test(clean)) {
      issues.push({
        code: 'invalid_selector_atom',
        pointer,
        message: `Invalid id: selector "${clean}"`,
      });
      return null;
    }
    return clean;
  }

  if (clean.startsWith('tier:')) {
    const tier = clean.slice('tier:'.length);
    if (!(TRUST_TIERS as readonly string[]).includes(tier)) {
      issues.push({
        code: 'invalid_selector_atom',
        pointer,
        message: `Invalid tier selector "${clean}" (expected core|workstation|worker|sandbox)`,
      });
      return null;
    }
    return clean;
  }

  if (clean.startsWith('kind:')) {
    const kind = clean.slice('kind:'.length);
    if (!VALID_KINDS.has(kind)) {
      issues.push({
        code: 'invalid_selector_atom',
        pointer,
        message: `Invalid kind selector "${clean}" (expected persistent|ephemeral)`,
      });
      return null;
    }
    return clean;
  }

  if (clean.startsWith('transport:')) {
    const tc = clean.slice('transport:'.length);
    if (!VALID_SELECTOR_TRANSPORTS.has(tc)) {
      issues.push({
        code: 'invalid_selector_atom',
        pointer,
        message: `Invalid transport selector "${clean}" (expected tailnet|lan-https|public-https|t3-relay)`,
      });
      return null;
    }
    return clean;
  }

  if (clean.startsWith('tag:')) {
    if (!ENV_TAG_RE.test(clean)) {
      issues.push({
        code: 'invalid_selector_atom',
        pointer,
        message: `Invalid tag selector "${clean}" (must match ^tag:[a-z0-9][a-z0-9._/-]{0,62}$)`,
      });
      return null;
    }
    return clean;
  }

  issues.push({
    code: 'invalid_selector_atom',
    pointer,
    message: `Unsupported environment selector atom "${clean}"`,
  });
  return null;
}

function validateDeviceSelectorAtom(
  atom: unknown,
  pointer: string,
  issues: PolicyValidationIssue[],
): string | null {
  if (typeof atom !== 'string' || atom.trim().length === 0) {
    issues.push({
      code: 'invalid_selector_atom',
      pointer,
      message: 'Device selector atom must be a non-empty string',
    });
    return null;
  }
  const clean = atom.trim();
  for (const forb of FORBIDDEN_ATOM_PREFIXES) {
    if (clean.toLowerCase().startsWith(forb.prefix)) {
      issues.push({
        code: 'selector_forbidden_atom',
        pointer,
        message: forb.reason,
      });
      return null;
    }
  }
  if (clean === '*') return '*';
  if (clean.startsWith('surface:')) {
    const surf = clean.slice('surface:'.length);
    if (!(VALID_SURFACES as readonly string[]).includes(surf)) {
      issues.push({
        code: 'invalid_selector_atom',
        pointer,
        message: `Invalid surface selector "${clean}" (expected mobile|desktop|browser)`,
      });
      return null;
    }
    return clean;
  }
  if (clean.startsWith('device:')) {
    if (!DEVICE_ATOM_RE.test(clean)) {
      issues.push({
        code: 'invalid_selector_atom',
        pointer,
        message: `Invalid device selector "${clean}" (expected device:<4-hex-id>)`,
      });
      return null;
    }
    return clean.toLowerCase();
  }
  issues.push({
    code: 'invalid_selector_atom',
    pointer,
    message: `Unsupported device selector atom "${clean}" (expected *, surface:*, or device:<4-hex>)`,
  });
  return null;
}

function normalizeSelector(
  raw: unknown,
  pointer: string,
  domain: 'env' | 'device',
  allowRelational: boolean,
  issues: PolicyValidationIssue[],
): SelectorObject | null {
  const validateAtom = (atom: unknown, atomPtr: string) =>
    domain === 'env'
      ? validateEnvSelectorAtom(atom, atomPtr, allowRelational, issues)
      : validateDeviceSelectorAtom(atom, atomPtr, issues);

  if (Array.isArray(raw)) {
    if (raw.length === 0) {
      issues.push({
        code: 'empty_selector',
        pointer,
        message: 'Selector array must contain at least one atom',
      });
      return null;
    }
    const match: string[] = [];
    for (let i = 0; i < raw.length; i += 1) {
      const a = validateAtom(raw[i], `${pointer}/${i}`);
      if (a && !match.includes(a)) match.push(a);
    }
    return { match };
  }

  if (!raw || typeof raw !== 'object') {
    issues.push({
      code: 'invalid_selector',
      pointer,
      message: 'Selector must be an object { match?, matchAll?, exclude? } or string[]',
    });
    return null;
  }

  const obj = raw as Record<string, unknown>;
  const allowedKeys = new Set(['match', 'matchAll', 'exclude']);
  for (const k of Object.keys(obj)) {
    if (!allowedKeys.has(k)) {
      issues.push({
        code: 'unknown_selector_key',
        pointer: `${pointer}/${k}`,
        message: `Unknown selector property "${k}" (allowed: match, matchAll, exclude)`,
      });
    }
  }

  const parseList = (key: 'match' | 'matchAll' | 'exclude'): string[] | undefined => {
    if (obj[key] === undefined) return undefined;
    if (!Array.isArray(obj[key])) {
      issues.push({
        code: 'invalid_selector',
        pointer: `${pointer}/${key}`,
        message: `Selector "${key}" must be an array of atoms`,
      });
      return undefined;
    }
    const list: string[] = [];
    for (let i = 0; i < (obj[key] as unknown[]).length; i += 1) {
      const a = validateAtom((obj[key] as unknown[])[i], `${pointer}/${key}/${i}`);
      if (a && !list.includes(a)) list.push(a);
    }
    return list;
  };

  const match = parseList('match');
  const matchAll = parseList('matchAll');
  const exclude = parseList('exclude');

  const hasMatch = Boolean(match && match.length > 0);
  const hasMatchAll = Boolean(matchAll && matchAll.length > 0);
  if (!hasMatch && !hasMatchAll) {
    issues.push({
      code: 'empty_selector',
      pointer,
      message: 'Selector must specify at least one non-empty "match" or "matchAll" array',
    });
    return null;
  }

  const out: SelectorObject = {};
  if (match && match.length > 0) out.match = match;
  if (matchAll && matchAll.length > 0) out.matchAll = matchAll;
  if (exclude && exclude.length > 0) out.exclude = exclude;
  return out;
}

function isValidPolicyAccessSpec(value: unknown): value is PolicyAccessSpec {
  return value === 'tier-default' || isValidPeerAccessLevel(value);
}

function normalizeDirectionalRule(
  raw: unknown,
  pointer: string,
  issues: PolicyValidationIssue[],
): DirectionalRule | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    issues.push({
      code: 'invalid_rule',
      pointer,
      message: 'Directional rule must be an object',
    });
    return null;
  }
  const obj = raw as Record<string, unknown>;
  const access = obj['access'];
  if (!isValidPolicyAccessSpec(access)) {
    issues.push({
      code: 'invalid_access_level',
      pointer: `${pointer}/access`,
      message:
        'access must be "tier-default" or one of: none, read-only, approval-required, auto-accept-edits, auto, full-access',
    });
    return null;
  }

  let selector: SelectorObject | null = null;
  if (obj['selector'] !== undefined) {
    selector = normalizeSelector(obj['selector'], `${pointer}/selector`, 'env', true, issues);
  } else if (obj['to'] !== undefined) {
    selector = normalizeSelector(obj['to'], `${pointer}/to`, 'env', true, issues);
  } else if (obj['from'] !== undefined) {
    selector = normalizeSelector(obj['from'], `${pointer}/from`, 'env', true, issues);
  } else {
    const selObj: Record<string, unknown> = {};
    if (obj['match'] !== undefined) selObj['match'] = obj['match'];
    if (obj['matchAll'] !== undefined) selObj['matchAll'] = obj['matchAll'];
    if (obj['exclude'] !== undefined) selObj['exclude'] = obj['exclude'];
    selector = normalizeSelector(selObj, pointer, 'env', true, issues);
  }

  if (!selector) return null;

  const out: DirectionalRule = {
    ...(selector.match ? { match: selector.match } : {}),
    ...(selector.matchAll ? { matchAll: selector.matchAll } : {}),
    ...(selector.exclude ? { exclude: selector.exclude } : {}),
    access,
  };
  if (typeof obj['comment'] === 'string' && obj['comment'].trim().length > 0) {
    out.comment = obj['comment'].trim().slice(0, 280);
  }
  return out;
}

function normalizeClientConsent(
  raw: unknown,
  pointer: string,
  issues: PolicyValidationIssue[],
): ClientConsentConfig | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    issues.push({
      code: 'invalid_client_consent',
      pointer,
      message: 'clientConsent must be an object { allowClients, defaultMaxProfile?, rules? }',
    });
    return null;
  }
  const obj = raw as Record<string, unknown>;
  if (typeof obj['allowClients'] !== 'boolean') {
    issues.push({
      code: 'invalid_client_consent',
      pointer: `${pointer}/allowClients`,
      message: 'clientConsent.allowClients must be a boolean',
    });
    return null;
  }
  let defaultMaxProfile: ClientProfileSpec | undefined;
  if (obj['defaultMaxProfile'] !== undefined) {
    if (
      typeof obj['defaultMaxProfile'] !== 'string' ||
      !VALID_CLIENT_PROFILES.has(obj['defaultMaxProfile'])
    ) {
      issues.push({
        code: 'invalid_client_consent',
        pointer: `${pointer}/defaultMaxProfile`,
        message: 'defaultMaxProfile must be one of: none, read-only, operate, full',
      });
    } else {
      defaultMaxProfile = obj['defaultMaxProfile'] as ClientProfileSpec;
    }
  }

  let rules: ClientConsentRule[] | undefined;
  if (obj['rules'] !== undefined) {
    if (!Array.isArray(obj['rules'])) {
      issues.push({
        code: 'invalid_client_consent',
        pointer: `${pointer}/rules`,
        message: 'clientConsent.rules must be an array',
      });
    } else {
      rules = [];
      for (let i = 0; i < obj['rules'].length; i += 1) {
        const item = obj['rules'][i];
        if (!item || typeof item !== 'object' || Array.isArray(item)) {
          issues.push({
            code: 'invalid_client_consent',
            pointer: `${pointer}/rules/${i}`,
            message: 'clientConsent rule must be an object { from, maxProfile }',
          });
          continue;
        }
        const rObj = item as Record<string, unknown>;
        const from = normalizeSelector(
          rObj['from'],
          `${pointer}/rules/${i}/from`,
          'device',
          false,
          issues,
        );
        const maxProfile = rObj['maxProfile'];
        if (typeof maxProfile !== 'string' || !VALID_CLIENT_PROFILES.has(maxProfile)) {
          issues.push({
            code: 'invalid_client_consent',
            pointer: `${pointer}/rules/${i}/maxProfile`,
            message: 'maxProfile must be one of: none, read-only, operate, full',
          });
          continue;
        }
        if (from) {
          rules.push({ from, maxProfile: maxProfile as ClientProfileSpec });
        }
      }
    }
  }

  const out: ClientConsentConfig = {
    allowClients: obj['allowClients'],
  };
  if (defaultMaxProfile !== undefined) out.defaultMaxProfile = defaultMaxProfile;
  else if (!obj['allowClients']) out.defaultMaxProfile = 'none';
  if (rules && rules.length > 0) out.rules = rules;
  return out;
}

export function synthesizeInitialPolicyDocument(
  tierMatrix: TierAccessMatrix,
  onboardPolicy: OnboardDefaultPolicy,
): MeshPolicyDocument {
  const surfaces = {} as Record<DeviceSurface, SurfaceDefaultPolicy>;
  for (const surface of VALID_SURFACES) {
    const sp = onboardPolicy.surfaces[surface];
    const tiers = sp?.tiers?.length ? sp.tiers : (['core', 'workstation'] as TrustTier[]);
    surfaces[surface] = {
      preset: sp?.preset ?? 'all-enrolled',
      scopeProfile: sp?.scopeProfile ?? (surface === 'browser' ? 'read-only' : 'operate'),
      targets: {
        match: tiers.map((t) => `tier:${t}`),
        exclude: ['kind:ephemeral'],
      },
      includeObserveOnly: sp?.includeObserveOnly ?? false,
    };
  }

  return {
    schemaVersion: 1,
    defaults: {
      environment: {
        preset: 'tier-default',
        tierMatrix: {
          core: { ...tierMatrix.core },
          workstation: { ...tierMatrix.workstation },
          worker: { ...tierMatrix.worker },
          sandbox: { ...tierMatrix.sandbox },
        },
      },
      clientDevice: {
        fanoutMode: onboardPolicy.fanoutMode,
        requireApproval: onboardPolicy.requireApprovalForCore ? { match: ['tier:core'] } : null,
        requireApprovalForFull: null,
        surfaces,
      },
    },
    nodes: {},
    devices: {},
    grants: [],
    denies: [],
  };
}

export function extractLegacyOnboardPolicy(doc: MeshPolicyDocument): OnboardDefaultPolicy {
  const surfaces = {} as Record<DeviceSurface, OnboardSurfacePolicy>;
  for (const surface of VALID_SURFACES) {
    const sp = doc.defaults.clientDevice.surfaces[surface];
    const matchAtoms = sp?.targets?.match ?? ['tier:core', 'tier:workstation'];
    const tiers: TrustTier[] = [];
    for (const atom of matchAtoms) {
      if (atom.startsWith('tier:')) {
        const tier = atom.slice('tier:'.length) as TrustTier;
        if ((TRUST_TIERS as readonly string[]).includes(tier) && !tiers.includes(tier)) {
          tiers.push(tier);
        }
      }
    }
    const preset: DevicePolicyPreset = sp?.preset ?? 'all-enrolled';
    surfaces[surface] = {
      preset,
      tiers: tiers.length > 0 ? tiers : ['core', 'workstation'],
      scopeProfile: sp?.scopeProfile ?? (surface === 'browser' ? 'read-only' : 'operate'),
      includeObserveOnly: Boolean(sp?.includeObserveOnly),
    };
  }

  const reqApp = doc.defaults.clientDevice.requireApproval;
  const requireApprovalForCore = Boolean(
    reqApp &&
      ((reqApp.match && (reqApp.match.includes('tier:core') || reqApp.match.includes('*'))) ||
        (reqApp.matchAll && reqApp.matchAll.includes('tier:core'))),
  );

  return {
    schemaVersion: 1,
    fanoutMode: doc.defaults.clientDevice.fanoutMode,
    requireApprovalForCore,
    surfaces,
  };
}

export function applyLegacyTierMatrixToPolicy(
  doc: MeshPolicyDocument,
  tierMatrix: TierAccessMatrix,
): MeshPolicyDocument {
  return {
    ...doc,
    defaults: {
      ...doc.defaults,
      environment: {
        ...doc.defaults.environment,
        tierMatrix: {
          core: { ...tierMatrix.core },
          workstation: { ...tierMatrix.workstation },
          worker: { ...tierMatrix.worker },
          sandbox: { ...tierMatrix.sandbox },
        },
      },
    },
  };
}

export function applyLegacyOnboardPolicyToPolicy(
  doc: MeshPolicyDocument,
  onboardPolicy: OnboardDefaultPolicy,
): MeshPolicyDocument {
  const synth = synthesizeInitialPolicyDocument(doc.defaults.environment.tierMatrix, onboardPolicy);
  return {
    ...doc,
    defaults: {
      ...doc.defaults,
      clientDevice: {
        ...doc.defaults.clientDevice,
        fanoutMode: synth.defaults.clientDevice.fanoutMode,
        requireApproval: onboardPolicy.requireApprovalForCore
          ? { match: ['tier:core'] }
          : null,
        surfaces: synth.defaults.clientDevice.surfaces,
      },
    },
  };
}

export function canonicalizePolicyJson(doc: MeshPolicyDocument): string {
  const sortedNodes: Record<string, NodePolicyConfig> = {};
  for (const key of Object.keys(doc.nodes).sort()) {
    sortedNodes[key] = doc.nodes[key]!;
  }
  const sortedDevices: Record<string, DevicePolicyConfig> = {};
  for (const key of Object.keys(doc.devices).sort()) {
    sortedDevices[key] = doc.devices[key]!;
  }
  const ordered: MeshPolicyDocument = {
    schemaVersion: 1,
    defaults: doc.defaults,
    nodes: sortedNodes,
    devices: sortedDevices,
    grants: doc.grants,
    denies: doc.denies,
    ...(doc.tests !== undefined ? { tests: doc.tests } : {}),
  };
  return JSON.stringify(ordered);
}

export function computePolicyEtag(revisionNumber: number, canonicalJson: string): string {
  const digest = crypto.createHash('sha256').update(canonicalJson, 'utf8').digest('hex').slice(0, 16);
  return `r${revisionNumber}-${digest}`;
}

export function validateAndNormalizePolicyObject(raw: unknown): {
  canonical: MeshPolicyDocument;
  canonicalJson: string;
  ruleCount: number;
  warnings: string[];
} {
  const issues: PolicyValidationIssue[] = [];
  const warnings: string[] = [];

  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new PolicyValidationError([
      { code: 'invalid_policy', pointer: '#', message: 'Policy root must be a JSON object' },
    ]);
  }

  const obj = raw as Record<string, unknown>;
  const allowedTop = new Set([
    'schemaVersion',
    'defaults',
    'nodes',
    'devices',
    'grants',
    'denies',
    'tests',
  ]);
  for (const k of Object.keys(obj)) {
    if (!allowedTop.has(k)) {
      issues.push({
        code: 'unknown_policy_key',
        pointer: `#/${k}`,
        message: `Unknown top-level property "${k}"`,
      });
    }
  }

  const schemaVersion = obj['schemaVersion'] ?? 1;
  if (schemaVersion !== 1) {
    issues.push({
      code: 'unsupported_schema_version',
      pointer: '#/schemaVersion',
      message: `Unsupported schemaVersion "${String(schemaVersion)}" (expected 1)`,
    });
  }

  // ---- defaults ----
  const rawDefaults =
    obj['defaults'] && typeof obj['defaults'] === 'object' && !Array.isArray(obj['defaults'])
      ? (obj['defaults'] as Record<string, unknown>)
      : {};
  if (obj['defaults'] !== undefined && (!obj['defaults'] || typeof obj['defaults'] !== 'object' || Array.isArray(obj['defaults']))) {
    issues.push({
      code: 'invalid_defaults',
      pointer: '#/defaults',
      message: 'defaults must be an object',
    });
  }

  // defaults.environment
  const rawEnvDef =
    rawDefaults['environment'] &&
    typeof rawDefaults['environment'] === 'object' &&
    !Array.isArray(rawDefaults['environment'])
      ? (rawDefaults['environment'] as Record<string, unknown>)
      : {};
  const rawEnvPreset = rawEnvDef['preset'] ?? 'tier-default';
  let defaultEnvPreset: EnvPolicyPreset = 'tier-default';
  if (typeof rawEnvPreset !== 'string' || !VALID_ENV_PRESET_SET.has(rawEnvPreset)) {
    issues.push({
      code: 'invalid_preset',
      pointer: '#/defaults/environment/preset',
      message: `Unknown environment preset "${String(rawEnvPreset)}"`,
    });
  } else {
    defaultEnvPreset = rawEnvPreset as EnvPolicyPreset;
  }

  const tierMatrix = cloneDefaultTierMatrix();
  if (rawEnvDef['tierMatrix'] !== undefined) {
    if (
      !rawEnvDef['tierMatrix'] ||
      typeof rawEnvDef['tierMatrix'] !== 'object' ||
      Array.isArray(rawEnvDef['tierMatrix'])
    ) {
      issues.push({
        code: 'invalid_tier_matrix',
        pointer: '#/defaults/environment/tierMatrix',
        message: 'tierMatrix must be an object',
      });
    } else {
      const tmObj = rawEnvDef['tierMatrix'] as Record<string, unknown>;
      for (const src of TRUST_TIERS) {
        if (!(src in tmObj)) continue;
        const row = tmObj[src];
        if (!row || typeof row !== 'object' || Array.isArray(row)) {
          issues.push({
            code: 'invalid_tier_matrix',
            pointer: `#/defaults/environment/tierMatrix/${src}`,
            message: `Invalid tierMatrix row for "${src}"`,
          });
          continue;
        }
        const rowObj = row as Record<string, unknown>;
        for (const dst of TRUST_TIERS) {
          if (!(dst in rowObj)) continue;
          const val = rowObj[dst];
          if (!isValidPeerAccessLevel(val)) {
            issues.push({
              code: 'invalid_access_level',
              pointer: `#/defaults/environment/tierMatrix/${src}/${dst}`,
              message: `Invalid access level "${String(val)}" for ${src} -> ${dst}`,
            });
          } else {
            tierMatrix[src][dst] = val;
          }
        }
      }
    }
  }

  let defaultEnvClientConsent: ClientConsentConfig | undefined;
  if (rawEnvDef['clientConsent'] !== undefined) {
    const cc = normalizeClientConsent(
      rawEnvDef['clientConsent'],
      '#/defaults/environment/clientConsent',
      issues,
    );
    if (cc) defaultEnvClientConsent = cc;
  }

  // defaults.clientDevice
  const rawDevDef =
    rawDefaults['clientDevice'] &&
    typeof rawDefaults['clientDevice'] === 'object' &&
    !Array.isArray(rawDefaults['clientDevice'])
      ? (rawDefaults['clientDevice'] as Record<string, unknown>)
      : {};
  const rawFanout = rawDevDef['fanoutMode'] ?? 'continuous';
  let defaultFanoutMode: FanoutMode = 'continuous';
  if (typeof rawFanout !== 'string' || !VALID_FANOUT_MODES.has(rawFanout)) {
    issues.push({
      code: 'invalid_fanout_mode',
      pointer: '#/defaults/clientDevice/fanoutMode',
      message: 'fanoutMode must be continuous, snapshot, or manual',
    });
  } else {
    defaultFanoutMode = rawFanout as FanoutMode;
  }

  let defaultRequireApproval: SelectorObject | null = null;
  if (rawDevDef['requireApproval'] !== undefined && rawDevDef['requireApproval'] !== null) {
    defaultRequireApproval = normalizeSelector(
      rawDevDef['requireApproval'],
      '#/defaults/clientDevice/requireApproval',
      'env',
      false,
      issues,
    );
  }
  let defaultRequireApprovalForFull: SelectorObject | null = null;
  if (
    rawDevDef['requireApprovalForFull'] !== undefined &&
    rawDevDef['requireApprovalForFull'] !== null
  ) {
    defaultRequireApprovalForFull = normalizeSelector(
      rawDevDef['requireApprovalForFull'],
      '#/defaults/clientDevice/requireApprovalForFull',
      'env',
      false,
      issues,
    );
  }

  const rawSurfaces =
    rawDevDef['surfaces'] &&
    typeof rawDevDef['surfaces'] === 'object' &&
    !Array.isArray(rawDevDef['surfaces'])
      ? (rawDevDef['surfaces'] as Record<string, unknown>)
      : {};

  const surfaces = {} as Record<DeviceSurface, SurfaceDefaultPolicy>;
  for (const surface of VALID_SURFACES) {
    const incoming =
      rawSurfaces[surface] &&
      typeof rawSurfaces[surface] === 'object' &&
      !Array.isArray(rawSurfaces[surface])
        ? (rawSurfaces[surface] as Record<string, unknown>)
        : {};
    const rawPreset = incoming['preset'] ?? 'all-enrolled';
    let preset: DevicePolicyPreset = 'all-enrolled';
    if (typeof rawPreset !== 'string' || !VALID_DEVICE_PRESET_SET.has(rawPreset)) {
      issues.push({
        code: 'invalid_preset',
        pointer: `#/defaults/clientDevice/surfaces/${surface}/preset`,
        message: `Unknown device preset "${String(rawPreset)}"`,
      });
    } else {
      preset = rawPreset as DevicePolicyPreset;
    }

    const defaultProf: ScopeProfile = surface === 'browser' ? 'read-only' : 'operate';
    const rawProf = incoming['scopeProfile'] ?? defaultProf;
    let scopeProfile: ScopeProfile = defaultProf;
    if (typeof rawProf !== 'string' || !VALID_PROFILES.has(rawProf)) {
      issues.push({
        code: 'invalid_scope_profile',
        pointer: `#/defaults/clientDevice/surfaces/${surface}/scopeProfile`,
        message: `Invalid scopeProfile "${String(rawProf)}"`,
      });
    } else {
      scopeProfile = rawProf as ScopeProfile;
    }

    let targets: SelectorObject | undefined = {
      match: ['tier:core', 'tier:workstation'],
      exclude: ['kind:ephemeral'],
    };
    if (incoming['targets'] !== undefined) {
      const parsedTargets = normalizeSelector(
        incoming['targets'],
        `#/defaults/clientDevice/surfaces/${surface}/targets`,
        'env',
        false,
        issues,
      );
      if (parsedTargets) targets = parsedTargets;
    }

    surfaces[surface] = {
      preset,
      scopeProfile,
      targets,
      includeObserveOnly: Boolean(incoming['includeObserveOnly']),
    };
  }

  let ruleCount = 0;

  // ---- nodes ----
  const nodes: Record<string, NodePolicyConfig> = {};
  if (obj['nodes'] !== undefined) {
    if (!obj['nodes'] || typeof obj['nodes'] !== 'object' || Array.isArray(obj['nodes'])) {
      issues.push({
        code: 'invalid_nodes',
        pointer: '#/nodes',
        message: 'nodes must be an object keyed by immutable environment UUID',
      });
    } else {
      const nodesObj = obj['nodes'] as Record<string, unknown>;
      const forbiddenNodeKeys = new Set(['__proto__', 'constructor', 'prototype']);
      const validNodeIdRe = /^[A-Za-z0-9._-]{1,128}$/;
      for (const [envId, rawNode] of Object.entries(nodesObj)) {
        const ptr = `#/nodes/${envId}`;
        // P2-1: Reject selector-like keys (label:*, zone:*), prototype-pollution keys, and invalid IDs
        if (forbiddenNodeKeys.has(envId) || !validNodeIdRe.test(envId)) {
          issues.push({
            code: 'invalid_node_key',
            pointer: ptr,
            message: `Node policy key "${envId}" must be a valid immutable environment ID matching ^[A-Za-z0-9._-]{1,128}$ (selector prefixes and prototype keys are forbidden)`,
          });
          continue;
        }
        if (!rawNode || typeof rawNode !== 'object' || Array.isArray(rawNode)) {
          issues.push({
            code: 'invalid_node_policy',
            pointer: ptr,
            message: 'Node policy must be an object',
          });
          continue;
        }
        const nObj = rawNode as Record<string, unknown>;
        const allowedNodeKeys = new Set([
          'preset',
          'allowGlobalGrants',
          'outbound',
          'inbound',
          'extraOutbound',
          'extraInbound',
          'clientConsent',
        ]);
        for (const k of Object.keys(nObj)) {
          if (!allowedNodeKeys.has(k)) {
            issues.push({
              code: 'unknown_node_policy_key',
              pointer: `${ptr}/${k}`,
              message: `Unknown node policy property "${k}"`,
            });
          }
        }

        // Strict ambiguity check: reject specifying both outbound & extraOutbound (or inbound & extraInbound)
        if (nObj['outbound'] !== undefined && nObj['extraOutbound'] !== undefined) {
          issues.push({
            code: 'ambiguous_node_rules',
            pointer: ptr,
            message: 'Cannot specify both "outbound" and "extraOutbound" on the same node',
          });
        }
        if (nObj['inbound'] !== undefined && nObj['extraInbound'] !== undefined) {
          issues.push({
            code: 'ambiguous_node_rules',
            pointer: ptr,
            message: 'Cannot specify both "inbound" and "extraInbound" on the same node',
          });
        }

        const nodeOut: NodePolicyConfig = {};
        if (nObj['preset'] !== undefined) {
          if (typeof nObj['preset'] !== 'string' || !VALID_ENV_PRESET_SET.has(nObj['preset'])) {
            issues.push({
              code: 'invalid_preset',
              pointer: `${ptr}/preset`,
              message: `Unknown environment preset "${String(nObj['preset'])}"`,
            });
          } else {
            nodeOut.preset = nObj['preset'] as EnvPolicyPreset;
          }
        }
        if (nObj['allowGlobalGrants'] !== undefined) {
          if (typeof nObj['allowGlobalGrants'] !== 'boolean') {
            issues.push({
              code: 'invalid_node_policy',
              pointer: `${ptr}/allowGlobalGrants`,
              message: 'allowGlobalGrants must be a boolean',
            });
          } else {
            nodeOut.allowGlobalGrants = nObj['allowGlobalGrants'];
          }
        }

        const parseDirList = (
          key: 'outbound' | 'inbound' | 'extraOutbound' | 'extraInbound',
        ): DirectionalRule[] | undefined => {
          if (nObj[key] === undefined) return undefined;
          if (!Array.isArray(nObj[key])) {
            issues.push({
              code: 'invalid_rule_list',
              pointer: `${ptr}/${key}`,
              message: `${key} must be an array of rules`,
            });
            return undefined;
          }
          const arr: DirectionalRule[] = [];
          for (let i = 0; i < (nObj[key] as unknown[]).length; i += 1) {
            ruleCount += 1;
            const r = normalizeDirectionalRule((nObj[key] as unknown[])[i], `${ptr}/${key}/${i}`, issues);
            if (r) arr.push(r);
          }
          return arr;
        };

        const outbound = parseDirList('outbound');
        const inbound = parseDirList('inbound');
        const extraOutbound = parseDirList('extraOutbound');
        const extraInbound = parseDirList('extraInbound');
        if (outbound !== undefined) nodeOut.outbound = outbound;
        if (inbound !== undefined) nodeOut.inbound = inbound;
        if (extraOutbound !== undefined) nodeOut.extraOutbound = extraOutbound;
        if (extraInbound !== undefined) nodeOut.extraInbound = extraInbound;

        if (nObj['clientConsent'] !== undefined) {
          const cc = normalizeClientConsent(nObj['clientConsent'], `${ptr}/clientConsent`, issues);
          if (cc) {
            nodeOut.clientConsent = cc;
            ruleCount += cc.rules?.length ?? 0;
          }
        }

        nodes[envId] = nodeOut;
      }
    }
  }

  // ---- devices ----
  const devices: Record<string, DevicePolicyConfig> = {};
  if (obj['devices'] !== undefined) {
    if (!obj['devices'] || typeof obj['devices'] !== 'object' || Array.isArray(obj['devices'])) {
      issues.push({
        code: 'invalid_devices',
        pointer: '#/devices',
        message: 'devices must be an object keyed by immutable 4-hex device ID',
      });
    } else {
      const devsObj = obj['devices'] as Record<string, unknown>;
      for (const [rawDevId, rawDev] of Object.entries(devsObj)) {
        const devId = rawDevId.toLowerCase();
        const ptr = `#/devices/${rawDevId}`;
        if (!/^[0-9a-f]{4}$/.test(devId)) {
          issues.push({
            code: 'invalid_device_key',
            pointer: ptr,
            message: `Device policy key "${rawDevId}" must be a 4-hex immutable device ID`,
          });
        }
        if (!rawDev || typeof rawDev !== 'object' || Array.isArray(rawDev)) {
          issues.push({
            code: 'invalid_device_policy',
            pointer: ptr,
            message: 'Device policy must be an object',
          });
          continue;
        }
        const dObj = rawDev as Record<string, unknown>;
        const allowedDevKeys = new Set([
          'preset',
          'targets',
          'scopeProfile',
          'fanoutMode',
          'requireApproval',
          'requireApprovalForFull',
        ]);
        for (const k of Object.keys(dObj)) {
          if (!allowedDevKeys.has(k)) {
            issues.push({
              code: 'unknown_device_policy_key',
              pointer: `${ptr}/${k}`,
              message: `Unknown device policy property "${k}"`,
            });
          }
        }

        const devOut: DevicePolicyConfig = {};
        if (dObj['preset'] !== undefined) {
          if (typeof dObj['preset'] !== 'string' || !VALID_DEVICE_PRESET_SET.has(dObj['preset'])) {
            issues.push({
              code: 'invalid_preset',
              pointer: `${ptr}/preset`,
              message: `Unknown device preset "${String(dObj['preset'])}"`,
            });
          } else {
            devOut.preset = dObj['preset'] as DevicePolicyPreset;
          }
        }
        if (dObj['targets'] !== undefined) {
          const t = normalizeSelector(dObj['targets'], `${ptr}/targets`, 'env', false, issues);
          if (t) devOut.targets = t;
        }
        if (dObj['scopeProfile'] !== undefined) {
          if (typeof dObj['scopeProfile'] !== 'string' || !VALID_PROFILES.has(dObj['scopeProfile'])) {
            issues.push({
              code: 'invalid_scope_profile',
              pointer: `${ptr}/scopeProfile`,
              message: `Invalid scopeProfile "${String(dObj['scopeProfile'])}"`,
            });
          } else {
            devOut.scopeProfile = dObj['scopeProfile'] as ScopeProfile;
          }
        }
        if (dObj['fanoutMode'] !== undefined) {
          if (typeof dObj['fanoutMode'] !== 'string' || !VALID_FANOUT_MODES.has(dObj['fanoutMode'])) {
            issues.push({
              code: 'invalid_fanout_mode',
              pointer: `${ptr}/fanoutMode`,
              message: `Invalid fanoutMode "${String(dObj['fanoutMode'])}"`,
            });
          } else {
            devOut.fanoutMode = dObj['fanoutMode'] as FanoutMode;
          }
        }
        if (dObj['requireApproval'] !== undefined) {
          if (dObj['requireApproval'] === null) {
            devOut.requireApproval = null;
          } else {
            const ra = normalizeSelector(
              dObj['requireApproval'],
              `${ptr}/requireApproval`,
              'env',
              false,
              issues,
            );
            if (ra) devOut.requireApproval = ra;
          }
        }
        if (dObj['requireApprovalForFull'] !== undefined) {
          if (dObj['requireApprovalForFull'] === null) {
            devOut.requireApprovalForFull = null;
          } else {
            const raf = normalizeSelector(
              dObj['requireApprovalForFull'],
              `${ptr}/requireApprovalForFull`,
              'env',
              false,
              issues,
            );
            if (raf) devOut.requireApprovalForFull = raf;
          }
        }

        if (devOut.preset === 'custom' && !devOut.targets) {
          issues.push({
            code: 'custom_preset_requires_targets',
            pointer: `${ptr}/targets`,
            message: 'Device preset "custom" requires a non-empty "targets" selector',
          });
        }

        devices[devId] = devOut;
      }
    }
  }

  // ---- grants ----
  const grants: GlobalGrantRule[] = [];
  if (obj['grants'] !== undefined) {
    if (!Array.isArray(obj['grants'])) {
      issues.push({ code: 'invalid_grants', pointer: '#/grants', message: 'grants must be an array' });
    } else {
      for (let i = 0; i < obj['grants'].length; i += 1) {
        ruleCount += 1;
        const ptr = `#/grants/${i}`;
        const item = obj['grants'][i];
        if (!item || typeof item !== 'object' || Array.isArray(item)) {
          issues.push({ code: 'invalid_grant', pointer: ptr, message: 'Grant rule must be an object' });
          continue;
        }
        const gObj = item as Record<string, unknown>;
        const from = normalizeSelector(gObj['from'], `${ptr}/from`, 'env', true, issues);
        const to = normalizeSelector(gObj['to'], `${ptr}/to`, 'env', true, issues);
        const access = gObj['access'];
        if (!isValidPolicyAccessSpec(access)) {
          issues.push({
            code: 'invalid_access_level',
            pointer: `${ptr}/access`,
            message: `Invalid grant access "${String(access)}"`,
          });
        }
        if (gObj['bidirectional'] !== undefined && typeof gObj['bidirectional'] !== 'boolean') {
          issues.push({
            code: 'invalid_grant',
            pointer: `${ptr}/bidirectional`,
            message: 'bidirectional must be a boolean',
          });
        }
        if (from && to && isValidPolicyAccessSpec(access)) {
          grants.push({
            ...(typeof gObj['id'] === 'string' && gObj['id'].trim() ? { id: gObj['id'].trim().slice(0, 80) } : {}),
            from,
            to,
            access,
            ...(gObj['bidirectional'] === true ? { bidirectional: true } : {}),
            ...(typeof gObj['comment'] === 'string' && gObj['comment'].trim()
              ? { comment: gObj['comment'].trim().slice(0, 280) }
              : {}),
          });
        }
      }
    }
  }

  // ---- denies ----
  const denies: GlobalDenyRule[] = [];
  if (obj['denies'] !== undefined) {
    if (!Array.isArray(obj['denies'])) {
      issues.push({ code: 'invalid_denies', pointer: '#/denies', message: 'denies must be an array' });
    } else {
      for (let i = 0; i < obj['denies'].length; i += 1) {
        ruleCount += 1;
        const ptr = `#/denies/${i}`;
        const item = obj['denies'][i];
        if (!item || typeof item !== 'object' || Array.isArray(item)) {
          issues.push({ code: 'invalid_deny', pointer: ptr, message: 'Deny rule must be an object' });
          continue;
        }
        const dObj = item as Record<string, unknown>;
        const from = normalizeSelector(dObj['from'], `${ptr}/from`, 'env', true, issues);
        const to = normalizeSelector(dObj['to'], `${ptr}/to`, 'env', true, issues);
        if (from && to) {
          denies.push({
            ...(typeof dObj['id'] === 'string' && dObj['id'].trim() ? { id: dObj['id'].trim().slice(0, 80) } : {}),
            from,
            to,
            ...(typeof dObj['reason'] === 'string' && dObj['reason'].trim()
              ? { reason: dObj['reason'].trim().slice(0, 280) }
              : {}),
          });
        }
      }
    }
  }

  // ---- optional tests (v1B placeholder bounds) ----
  let tests: unknown[] | undefined;
  if (obj['tests'] !== undefined) {
    if (!Array.isArray(obj['tests'])) {
      issues.push({
        code: 'invalid_tests',
        pointer: '#/tests',
        message: 'tests must be an array when provided',
      });
    } else if (obj['tests'].length > MAX_POLICY_TESTS) {
      issues.push({
        code: 'policy_test_limit_exceeded',
        pointer: '#/tests',
        message: `Policy tests exceed maximum of ${MAX_POLICY_TESTS} entries`,
      });
    } else {
      tests = obj['tests'];
      if (tests.length > 0) {
        warnings.push('Inline policy "tests" are preserved in storage; execution is scheduled for v1B.');
      }
    }
  }

  if (ruleCount > MAX_POLICY_RULES) {
    issues.push({
      code: 'policy_rule_limit_exceeded',
      pointer: '#',
      message: `Policy exceeds maximum rule count of ${MAX_POLICY_RULES} (found ${ruleCount})`,
    });
  }

  if (issues.length > 0) {
    const primaryCode = issues.some((i) => i.code === 'ambiguous_node_rules')
      ? 'ambiguous_node_rules'
      : issues.some((i) => i.code === 'selector_forbidden_atom')
        ? 'selector_forbidden_atom'
        : issues.some((i) => i.code === 'policy_rule_limit_exceeded')
          ? 'policy_rule_limit_exceeded'
          : issues[0]!.code;
    throw new PolicyValidationError(issues, primaryCode);
  }

  const canonical: MeshPolicyDocument = {
    schemaVersion: 1,
    defaults: {
      environment: {
        preset: defaultEnvPreset,
        tierMatrix,
        ...(defaultEnvClientConsent ? { clientConsent: defaultEnvClientConsent } : {}),
      },
      clientDevice: {
        fanoutMode: defaultFanoutMode,
        requireApproval: defaultRequireApproval,
        requireApprovalForFull: defaultRequireApprovalForFull,
        surfaces,
      },
    },
    nodes,
    devices,
    grants,
    denies,
    ...(tests !== undefined ? { tests } : {}),
  };

  const canonicalJson = canonicalizePolicyJson(canonical);
  return { canonical, canonicalJson, ruleCount, warnings };
}

export function parseAndValidatePolicySource(rawSource: string): {
  rawSource: string;
  canonical: MeshPolicyDocument;
  canonicalJson: string;
  ruleCount: number;
  warnings: string[];
} {
  let parsed: unknown;
  try {
    parsed = parseHuJson(rawSource, { maxBytes: MAX_POLICY_BYTES });
  } catch (err) {
    if (err instanceof HuJsonSyntaxError) {
      throw new PolicyValidationError(
        [
          {
            code: err.code,
            pointer: '#',
            message: err.message,
            line: err.line,
            col: err.col,
          },
        ],
        err.code,
      );
    }
    throw err;
  }
  const validated = validateAndNormalizePolicyObject(parsed);
  return {
    rawSource,
    ...validated,
  };
}

// ============================================================================
// Selector Evaluation
// ============================================================================

export type PolicyEnvView = Pick<
  EnvironmentRecord,
  'id' | 'label' | 'trust_tier' | 'lifecycle' | 'transport_class' | 'status' | 'mesh_enabled' | 'online'
> & {
  activated_by_kind?: 'owner' | 'agent-token' | null;
};

export type PolicyDeviceView = Pick<
  DeviceRecord,
  | 'id'
  | 'label'
  | 'surface'
  | 'default_profile'
  | 'policy_preset'
  | 'fanout_mode'
  | 'enrolled_by_kind'
  | 'revoked_at'
>;

function hasSharedTag(tagsA: readonly string[], tagsB: readonly string[]): boolean {
  if (tagsA.length === 0 || tagsB.length === 0) return false;
  const setB = new Set(tagsB);
  for (const t of tagsA) {
    if (setB.has(t)) return true;
  }
  return false;
}

export function matchEnvAtom(
  atom: string,
  subject: PolicyEnvView,
  subjectTags: readonly string[],
  peerTags?: readonly string[],
): boolean {
  if (atom === '*') return true;
  if (atom === 'same-tag') {
    return peerTags ? hasSharedTag(subjectTags, peerTags) : false;
  }
  if (atom.startsWith('id:')) {
    return subject.id === atom.slice('id:'.length);
  }
  if (atom.startsWith('tier:')) {
    return subject.trust_tier === atom.slice('tier:'.length);
  }
  if (atom.startsWith('kind:')) {
    return subject.lifecycle === atom.slice('kind:'.length);
  }
  if (atom.startsWith('transport:')) {
    return subject.transport_class === atom.slice('transport:'.length);
  }
  if (atom.startsWith('tag:')) {
    return subjectTags.includes(atom);
  }
  return false;
}

export function matchEnvSelector(
  selector: SelectorObject | null | undefined,
  subject: PolicyEnvView,
  subjectTags: readonly string[],
  peerTags?: readonly string[],
): boolean {
  if (!selector) return false;
  const hasMatch = Boolean(selector.match && selector.match.length > 0);
  const hasMatchAll = Boolean(selector.matchAll && selector.matchAll.length > 0);
  if (!hasMatch && !hasMatchAll) return false;

  if (hasMatch) {
    const anyOk = selector.match!.some((atom) => matchEnvAtom(atom, subject, subjectTags, peerTags));
    if (!anyOk) return false;
  }
  if (hasMatchAll) {
    const allOk = selector.matchAll!.every((atom) =>
      matchEnvAtom(atom, subject, subjectTags, peerTags),
    );
    if (!allOk) return false;
  }
  if (selector.exclude && selector.exclude.length > 0) {
    const excluded = selector.exclude.some((atom) =>
      matchEnvAtom(atom, subject, subjectTags, peerTags),
    );
    if (excluded) return false;
  }
  return true;
}

export function matchDeviceSelector(
  selector: SelectorObject | null | undefined,
  device: Pick<DeviceRecord, 'id' | 'surface'>,
): boolean {
  if (!selector) return false;
  const hasMatch = Boolean(selector.match && selector.match.length > 0);
  const hasMatchAll = Boolean(selector.matchAll && selector.matchAll.length > 0);
  if (!hasMatch && !hasMatchAll) return false;

  const evalAtom = (atom: string): boolean => {
    if (atom === '*') return true;
    if (atom.startsWith('surface:')) return device.surface === atom.slice('surface:'.length);
    if (atom.startsWith('device:')) return device.id.toLowerCase() === atom.slice('device:'.length).toLowerCase();
    return false;
  };

  if (hasMatch && !selector.match!.some(evalAtom)) return false;
  if (hasMatchAll && !selector.matchAll!.every(evalAtom)) return false;
  if (selector.exclude && selector.exclude.some(evalAtom)) return false;
  return true;
}

// ============================================================================
// Effective Node Policy Resolution
// ============================================================================

export interface EffectiveNodePolicy {
  preset: EnvPolicyPreset;
  allowGlobalGrants: boolean;
  outbound: DirectionalRule[];
  inbound: DirectionalRule[];
  clientConsent: ClientConsentConfig;
}

export function defaultClientConsentForTier(trustTier: TrustTier): ClientConsentConfig {
  if (trustTier === 'core' || trustTier === 'workstation') {
    return { allowClients: true, defaultMaxProfile: 'full' };
  }
  return { allowClients: false, defaultMaxProfile: 'none' };
}

export function resolveEffectiveNodePolicy(
  policy: MeshPolicyDocument,
  env: Pick<EnvironmentRecord, 'id' | 'trust_tier'>,
): EffectiveNodePolicy {
  const nodeCfg = policy.nodes[env.id];
  const presetName: EnvPolicyPreset = nodeCfg?.preset ?? policy.defaults.environment.preset;
  const presetDef = ENV_PRESET_DEFINITIONS[presetName] ?? ENV_PRESET_DEFINITIONS['tier-default'];

  const allowGlobalGrants = nodeCfg?.allowGlobalGrants ?? presetDef.allowGlobalGrants;

  const outbound: DirectionalRule[] =
    nodeCfg?.outbound !== undefined
      ? [...nodeCfg.outbound]
      : nodeCfg?.extraOutbound !== undefined
        ? [...presetDef.outbound, ...nodeCfg.extraOutbound]
        : [...presetDef.outbound];

  const inbound: DirectionalRule[] =
    nodeCfg?.inbound !== undefined
      ? [...nodeCfg.inbound]
      : nodeCfg?.extraInbound !== undefined
        ? [...presetDef.inbound, ...nodeCfg.extraInbound]
        : [...presetDef.inbound];

  const clientConsent: ClientConsentConfig =
    nodeCfg?.clientConsent !== undefined
      ? nodeCfg.clientConsent
      : presetDef.clientConsent === 'tier-default'
        ? (policy.defaults.environment.clientConsent ?? defaultClientConsentForTier(env.trust_tier))
        : presetDef.clientConsent;

  return {
    preset: presetName,
    allowGlobalGrants,
    outbound,
    inbound,
    clientConsent,
  };
}

// ============================================================================
// Axis 1 Compiler (Environment -> Environment) + Explain Trace
// ============================================================================

function maxAccess(a: PeerAccessLevel, b: PeerAccessLevel): PeerAccessLevel {
  return ACCESS_RANK[a] >= ACCESS_RANK[b] ? a : b;
}

function minAccess(a: PeerAccessLevel, b: PeerAccessLevel): PeerAccessLevel {
  return ACCESS_RANK[a] <= ACCESS_RANK[b] ? a : b;
}

export function isEdgeOverrideUnexpired(
  edgePolicy: Pick<MeshEdgePolicyRecord, 'access_override' | 'override_expires_at'> | null | undefined,
  nowMs: number,
): boolean {
  if (!edgePolicy || edgePolicy.access_override === null) return false;
  if (!edgePolicy.override_expires_at) return true;
  const expMs = Date.parse(edgePolicy.override_expires_at);
  return Number.isNaN(expMs) || expMs > nowMs;
}

export function getEdgeOverrideSource(
  edgePolicy: Pick<MeshEdgePolicyRecord, 'approved_by' | 'override_source'> | null | undefined,
): MeshEdgeOverrideSource {
  if (!edgePolicy) return 'owner';
  if (
    edgePolicy.override_source === 'owner' ||
    edgePolicy.override_source === 'agent' ||
    edgePolicy.override_source === 'worker_token'
  ) {
    return edgePolicy.override_source;
  }
  if (edgePolicy.approved_by?.startsWith('worker-token:')) return 'worker_token';
  if (!edgePolicy.approved_by) return 'agent';
  return 'owner';
}

export interface EdgeExplainTrace {
  sourceEnvId: string;
  sourceLabel: string;
  targetEnvId: string;
  targetLabel: string;
  sourceTags: string[];
  targetTags: string[];
  desiredAccess: PeerAccessLevel;
  compiledAccess: PeerAccessLevel;
  steps: {
    hardSafetyGate: { blocked: boolean; reason: string | null };
    ownerOverride: {
      applied: boolean;
      access: PeerAccessLevel | null;
      approvedBy: string | null;
      expiresAt: string | null;
    };
    explicitDeny: {
      matched: boolean;
      ruleIndex: number | null;
      ruleId: string | null;
      reason: string | null;
    };
    mutualConsent: {
      sourcePreset: EnvPolicyPreset;
      targetPreset: EnvPolicyPreset;
      sourceOffer: PeerAccessLevel;
      sourceMatchedRules: number;
      targetCap: PeerAccessLevel;
      targetMatchedRules: number;
      nodeEdge: PeerAccessLevel;
    };
    globalGrants: {
      sourceAllowGlobalGrants: boolean;
      targetAllowGlobalGrants: boolean;
      gatedOut: boolean;
      grantEdge: PeerAccessLevel;
      matchedGrantIndices: number[];
    };
    nonOwnerCap: {
      applied: boolean;
      source: MeshEdgeOverrideSource | null;
      overrideAccess: PeerAccessLevel | null;
      approvedBy: string | null;
      expiresAt: string | null;
    };
  };
  summary: string;
}

export interface CompileEdgeInput {
  policy: MeshPolicyDocument;
  source: PolicyEnvView;
  target: PolicyEnvView;
  tagsByEnvId: ReadonlyMap<string, readonly string[]>;
  edgePolicy?: MeshEdgePolicyRecord | null;
  peerLinksFrozen?: boolean;
  nowMs?: number;
}

export function compileEdgeAccess(input: CompileEdgeInput): EdgeExplainTrace {
  const { policy, source, target, tagsByEnvId, edgePolicy } = input;
  const nowMs = input.nowMs ?? Date.now();
  const sourceTags = [...(tagsByEnvId.get(source.id) ?? [])];
  const targetTags = [...(tagsByEnvId.get(target.id) ?? [])];
  const tierMatrix = policy.defaults.environment.tierMatrix;

  const resolveSpec = (spec: PolicyAccessSpec): PeerAccessLevel =>
    spec === 'tier-default' ? tierMatrix[source.trust_tier][target.trust_tier] : spec;

  const srcNode = resolveEffectiveNodePolicy(policy, source);
  const dstNode = resolveEffectiveNodePolicy(policy, target);

  const baseTrace = (
    desiredAccess: PeerAccessLevel,
    compiledAccess: PeerAccessLevel,
    partial: Partial<EdgeExplainTrace['steps']>,
    summary: string,
  ): EdgeExplainTrace => ({
    sourceEnvId: source.id,
    sourceLabel: source.label,
    targetEnvId: target.id,
    targetLabel: target.label,
    sourceTags,
    targetTags,
    desiredAccess,
    compiledAccess,
    steps: {
      hardSafetyGate: partial.hardSafetyGate ?? { blocked: false, reason: null },
      ownerOverride: partial.ownerOverride ?? {
        applied: false,
        access: null,
        approvedBy: null,
        expiresAt: null,
      },
      explicitDeny: partial.explicitDeny ?? {
        matched: false,
        ruleIndex: null,
        ruleId: null,
        reason: null,
      },
      mutualConsent: partial.mutualConsent ?? {
        sourcePreset: srcNode.preset,
        targetPreset: dstNode.preset,
        sourceOffer: 'none',
        sourceMatchedRules: 0,
        targetCap: 'none',
        targetMatchedRules: 0,
        nodeEdge: 'none',
      },
      globalGrants: partial.globalGrants ?? {
        sourceAllowGlobalGrants: srcNode.allowGlobalGrants,
        targetAllowGlobalGrants: dstNode.allowGlobalGrants,
        gatedOut: !(srcNode.allowGlobalGrants && dstNode.allowGlobalGrants),
        grantEdge: 'none',
        matchedGrantIndices: [],
      },
      nonOwnerCap: partial.nonOwnerCap ?? {
        applied: false,
        source: null,
        overrideAccess: null,
        approvedBy: null,
        expiresAt: null,
      },
    },
    summary,
  });

  // Step 1: Hard Safety Gates (never overridable)
  if (source.id === target.id) {
    return baseTrace('none', 'none', { hardSafetyGate: { blocked: true, reason: 'self_edge' } }, 'Self-edge is always none');
  }
  if (source.status === 'quarantined' || source.status === 'decommissioning') {
    return baseTrace(
      'none',
      'none',
      { hardSafetyGate: { blocked: true, reason: `source_${source.status}` } },
      `Blocked by hard safety gate: source "${source.label}" is ${source.status}`,
    );
  }
  if (target.status === 'quarantined' || target.status === 'decommissioning') {
    return baseTrace(
      'none',
      'none',
      { hardSafetyGate: { blocked: true, reason: `target_${target.status}` } },
      `Blocked by hard safety gate: target "${target.label}" is ${target.status}`,
    );
  }
  if (source.mesh_enabled === 0) {
    return baseTrace(
      'none',
      'none',
      { hardSafetyGate: { blocked: true, reason: 'source_mesh_disabled' } },
      `Blocked by hard safety gate: source "${source.label}" has meshEnabled=false`,
    );
  }
  if (target.mesh_enabled === 0) {
    return baseTrace(
      'none',
      'none',
      { hardSafetyGate: { blocked: true, reason: 'target_mesh_disabled' } },
      `Blocked by hard safety gate: target "${target.label}" has meshEnabled=false`,
    );
  }

  // Evaluate compiled policy (Steps 3 + 4) so explain trace & agent caps always know `compiledAccess`
  let deniedIdx: number | null = null;
  let deniedRule: GlobalDenyRule | null = null;
  for (let i = 0; i < policy.denies.length; i += 1) {
    const d = policy.denies[i]!;
    if (
      matchEnvSelector(d.from, source, sourceTags, targetTags) &&
      matchEnvSelector(d.to, target, targetTags, sourceTags)
    ) {
      deniedIdx = i;
      deniedRule = d;
      break;
    }
  }

  let sourceOffer: PeerAccessLevel = 'none';
  let sourceMatchedRules = 0;
  for (const rule of srcNode.outbound) {
    const sel: SelectorObject = {
      ...(rule.match ? { match: rule.match } : {}),
      ...(rule.matchAll ? { matchAll: rule.matchAll } : {}),
      ...(rule.exclude ? { exclude: rule.exclude } : {}),
    };
    if (matchEnvSelector(sel, target, targetTags, sourceTags)) {
      sourceMatchedRules += 1;
      sourceOffer = maxAccess(sourceOffer, resolveSpec(rule.access));
    }
  }

  let targetCap: PeerAccessLevel = 'none';
  let targetMatchedRules = 0;
  for (const rule of dstNode.inbound) {
    const sel: SelectorObject = {
      ...(rule.match ? { match: rule.match } : {}),
      ...(rule.matchAll ? { matchAll: rule.matchAll } : {}),
      ...(rule.exclude ? { exclude: rule.exclude } : {}),
    };
    if (matchEnvSelector(sel, source, sourceTags, targetTags)) {
      targetMatchedRules += 1;
      targetCap = maxAccess(targetCap, resolveSpec(rule.access));
    }
  }

  const nodeEdge = minAccess(sourceOffer, targetCap);

  const grantsAllowed = srcNode.allowGlobalGrants && dstNode.allowGlobalGrants;
  let grantEdge: PeerAccessLevel = 'none';
  const matchedGrantIndices: number[] = [];
  if (grantsAllowed) {
    for (let i = 0; i < policy.grants.length; i += 1) {
      const g = policy.grants[i]!;
      const forward =
        matchEnvSelector(g.from, source, sourceTags, targetTags) &&
        matchEnvSelector(g.to, target, targetTags, sourceTags);
      const reverse =
        g.bidirectional === true &&
        matchEnvSelector(g.from, target, targetTags, sourceTags) &&
        matchEnvSelector(g.to, source, sourceTags, targetTags);
      if (forward || reverse) {
        matchedGrantIndices.push(i);
        grantEdge = maxAccess(grantEdge, resolveSpec(g.access));
      }
    }
  }

  const compiledAccess: PeerAccessLevel = deniedRule ? 'none' : maxAccess(nodeEdge, grantEdge);

  const sharedSteps = {
    explicitDeny: deniedRule
      ? {
          matched: true,
          ruleIndex: deniedIdx,
          ruleId: deniedRule.id ?? null,
          reason: deniedRule.reason ?? null,
        }
      : { matched: false, ruleIndex: null, ruleId: null, reason: null },
    mutualConsent: {
      sourcePreset: srcNode.preset,
      targetPreset: dstNode.preset,
      sourceOffer,
      sourceMatchedRules,
      targetCap,
      targetMatchedRules,
      nodeEdge,
    },
    globalGrants: {
      sourceAllowGlobalGrants: srcNode.allowGlobalGrants,
      targetAllowGlobalGrants: dstNode.allowGlobalGrants,
      gatedOut: !grantsAllowed,
      grantEdge,
      matchedGrantIndices,
    },
  };

  // Step 2: True-owner per-edge break-glass override (NEVER applies to agent or worker_token rows!)
  const hasActiveOverride = isEdgeOverrideUnexpired(edgePolicy, nowMs);
  const overrideSource = hasActiveOverride ? getEdgeOverrideSource(edgePolicy) : null;
  if (hasActiveOverride && overrideSource === 'owner') {
    const desired = edgePolicy!.access_override!;
    return baseTrace(
      desired,
      compiledAccess,
      {
        ...sharedSteps,
        ownerOverride: {
          applied: true,
          access: desired,
          approvedBy: edgePolicy!.approved_by ?? null,
          expiresAt: edgePolicy!.override_expires_at ?? null,
        },
      },
      `True-owner break-glass override sets access=${desired} (compiled policy was ${compiledAccess})`,
    );
  }

  // Step 3: Explicit Deny wins
  if (deniedRule) {
    return baseTrace(
      'none',
      'none',
      sharedSteps,
      `Denied by global deny rule #${deniedIdx}${deniedRule.reason ? ` (${deniedRule.reason})` : ''}`,
    );
  }

  // Step 5: Non-owner edge cap (agent or worker_token) -> min_rank(compiled, edgeOverride)
  if (hasActiveOverride && (overrideSource === 'agent' || overrideSource === 'worker_token')) {
    const capped = minAccess(compiledAccess, edgePolicy!.access_override!);
    return baseTrace(
      capped,
      compiledAccess,
      {
        ...sharedSteps,
        nonOwnerCap: {
          applied: true,
          source: overrideSource,
          overrideAccess: edgePolicy!.access_override!,
          approvedBy: edgePolicy!.approved_by ?? null,
          expiresAt: edgePolicy!.override_expires_at ?? null,
        },
      },
      `Capped by ${overrideSource} override (${edgePolicy!.access_override!}) against compiled ${compiledAccess} -> ${capped}`,
    );
  }

  // Step 4 result
  let summary: string;
  if (compiledAccess === 'none') {
    if (sourceOffer === 'none' && targetCap === 'none' && grantEdge === 'none') {
      summary = `No matching outbound/inbound rules or global grants (${srcNode.preset} -> ${dstNode.preset})`;
    } else if (sourceOffer === 'none') {
      summary = `Source "${source.label}" (${srcNode.preset}) offers none to "${target.label}"`;
    } else if (targetCap === 'none') {
      summary = `Target "${target.label}" (${dstNode.preset}) caps inbound from "${source.label}" at none`;
    } else {
      summary = `Resolved to none (${srcNode.preset} -> ${dstNode.preset})`;
    }
  } else if (ACCESS_RANK[grantEdge] > ACCESS_RANK[nodeEdge]) {
    summary = `Granted ${compiledAccess} via global grant(s) [${matchedGrantIndices.map((i) => `#${i}`).join(', ')}]`;
  } else {
    summary = `Mutual consent min(offer=${sourceOffer}, cap=${targetCap}) = ${compiledAccess} (${srcNode.preset} -> ${dstNode.preset})`;
  }

  return baseTrace(compiledAccess, compiledAccess, sharedSteps, summary);
}

// ============================================================================
// Axis 2 Compiler (Client Device -> Environment) + Explain Trace
// ============================================================================

function maxClientProfile(a: ClientProfileSpec, b: ClientProfileSpec): ClientProfileSpec {
  return CLIENT_PROFILE_RANK[a] >= CLIENT_PROFILE_RANK[b] ? a : b;
}

function minClientProfile(a: ClientProfileSpec, b: ClientProfileSpec): ClientProfileSpec {
  return CLIENT_PROFILE_RANK[a] <= CLIENT_PROFILE_RANK[b] ? a : b;
}

export interface DeviceEnvExplainTrace {
  deviceId: string;
  deviceLabel: string;
  envId: string;
  envLabel: string;
  envTags: string[];
  desiredProfile: ClientProfileSpec;
  requiresApproval: boolean;
  approvalReasons: string[];
  skippedReason: string | null;
  steps: {
    hardSafetyGate: { blocked: boolean; reason: string | null };
    clientConsent: {
      allowClients: boolean;
      defaultMaxProfile: ClientProfileSpec;
      matchedRuleIndices: number[];
      cap: ClientProfileSpec;
    };
    devicePolicy: {
      preset: DevicePolicyPreset;
      fanoutMode: FanoutMode;
      requestedProfile: ScopeProfile;
      effectiveProfile: ScopeProfile;
      matched: boolean;
      offer: ClientProfileSpec;
      reason: string;
    };
    approvalGate: {
      required: boolean;
      reasons: string[];
    };
  };
  summary: string;
}

export interface CompileDeviceEnvInput {
  policy: MeshPolicyDocument;
  device: PolicyDeviceView;
  env: PolicyEnvView;
  tagsByEnvId: ReadonlyMap<string, readonly string[]>;
  frozen: ReconcileFrozenState;
  explicitEnvIds?: ReadonlySet<string> | null;
  /** Existing linked env IDs for manual/snapshot devices so clientConsent/isolated revokes still apply. */
  existingLinkedEnvIds?: ReadonlySet<string> | null;
  scopeProfileOverride?: ScopeProfile;
  activatedByActorKind?: ActorKind;
  isContinuousFanout?: boolean;
}

export function compileDeviceEnvAccess(input: CompileDeviceEnvInput): DeviceEnvExplainTrace {
  const { policy, device, env, tagsByEnvId, frozen } = input;
  const envTags = [...(tagsByEnvId.get(env.id) ?? [])];
  const devCfg = policy.devices[device.id.toLowerCase()];
  const surfaceDefaults =
    policy.defaults.clientDevice.surfaces[device.surface] ??
    policy.defaults.clientDevice.surfaces.desktop;

  const preset: DevicePolicyPreset = devCfg?.preset ?? device.policy_preset ?? surfaceDefaults.preset;
  const fanoutMode: FanoutMode =
    devCfg?.fanoutMode ?? device.fanout_mode ?? policy.defaults.clientDevice.fanoutMode;
  const requestedProfile: ScopeProfile =
    input.scopeProfileOverride ?? devCfg?.scopeProfile ?? device.default_profile ?? surfaceDefaults.scopeProfile;
  const effectiveProfile: ScopeProfile =
    device.enrolled_by_kind === 'agent-token' ? 'read-only' : requestedProfile;

  const nodePolicy = resolveEffectiveNodePolicy(policy, env);
  const cc = nodePolicy.clientConsent;

  const makeTrace = (
    desiredProfile: ClientProfileSpec,
    requiresApproval: boolean,
    approvalReasons: string[],
    skippedReason: string | null,
    hardGate: { blocked: boolean; reason: string | null },
    clientConsentStep: DeviceEnvExplainTrace['steps']['clientConsent'],
    devicePolicyStep: DeviceEnvExplainTrace['steps']['devicePolicy'],
    summary: string,
  ): DeviceEnvExplainTrace => ({
    deviceId: device.id,
    deviceLabel: device.label,
    envId: env.id,
    envLabel: env.label,
    envTags,
    desiredProfile,
    requiresApproval,
    approvalReasons,
    skippedReason,
    steps: {
      hardSafetyGate: hardGate,
      clientConsent: clientConsentStep,
      devicePolicy: devicePolicyStep,
      approvalGate: { required: requiresApproval, reasons: approvalReasons },
    },
    summary,
  });

  const emptyConsent: DeviceEnvExplainTrace['steps']['clientConsent'] = {
    allowClients: cc.allowClients,
    defaultMaxProfile: cc.defaultMaxProfile ?? 'none',
    matchedRuleIndices: [],
    cap: 'none',
  };
  const emptyDevStep: DeviceEnvExplainTrace['steps']['devicePolicy'] = {
    preset,
    fanoutMode,
    requestedProfile,
    effectiveProfile,
    matched: false,
    offer: 'none',
    reason: 'blocked_by_hard_gate',
  };

  // Step 1: Hard Safety Gates (never overridable)
  if (device.revoked_at !== null) {
    return makeTrace(
      'none',
      false,
      [],
      'device_revoked',
      { blocked: true, reason: 'device_revoked' },
      emptyConsent,
      emptyDevStep,
      'Device is permanently revoked (revoked_at tombstone set)',
    );
  }
  if (frozen.deviceFanout) {
    return makeTrace(
      'none',
      false,
      [],
      'device_fanout_frozen',
      { blocked: true, reason: 'device_fanout_frozen' },
      emptyConsent,
      emptyDevStep,
      'Device fan-out is frozen by incident containment (reconcile_frozen.deviceFanout)',
    );
  }
  const includeObserveOnly = Boolean(surfaceDefaults.includeObserveOnly);
  if (
    env.status === 'quarantined' ||
    env.status === 'decommissioning' ||
    env.status === 'needs_reauth' ||
    (env.status === 'observe_only' && !includeObserveOnly)
  ) {
    return makeTrace(
      'none',
      false,
      [],
      `env_status_${env.status}`,
      { blocked: true, reason: `env_status_${env.status}` },
      emptyConsent,
      emptyDevStep,
      `Environment "${env.label}" status "${env.status}" is excluded from device fan-out`,
    );
  }
  if (device.enrolled_by_kind === 'agent-token') {
    if (env.trust_tier === 'core') {
      return makeTrace(
        'none',
        false,
        [],
        'agent_enrolled_core_forbidden',
        { blocked: true, reason: 'agent_enrolled_core_forbidden' },
        emptyConsent,
        emptyDevStep,
        'H-16: Agent-enrolled devices cannot target core trust-tier environments',
      );
    }
    if (fanoutMode === 'continuous' || input.isContinuousFanout) {
      return makeTrace(
        'none',
        false,
        [],
        'agent_enrolled_continuous_forbidden',
        { blocked: true, reason: 'agent_enrolled_continuous_forbidden' },
        emptyConsent,
        emptyDevStep,
        'H-16: Agent-enrolled devices cannot use continuous fan-out',
      );
    }
  }

  // Step 2: Target Host Client Consent (B.clientConsent)
  let clientCap: ClientProfileSpec = 'none';
  const matchedConsentRules: number[] = [];
  if (cc.allowClients) {
    if (cc.rules && cc.rules.length > 0) {
      let ruleMax: ClientProfileSpec | null = null;
      for (let i = 0; i < cc.rules.length; i += 1) {
        const rule = cc.rules[i]!;
        if (matchDeviceSelector(rule.from, device)) {
          matchedConsentRules.push(i);
          ruleMax = ruleMax === null ? rule.maxProfile : maxClientProfile(ruleMax, rule.maxProfile);
        }
      }
      clientCap = ruleMax !== null ? ruleMax : (cc.defaultMaxProfile ?? 'none');
    } else {
      clientCap = cc.defaultMaxProfile ?? 'none';
    }
  }
  const consentStep: DeviceEnvExplainTrace['steps']['clientConsent'] = {
    allowClients: cc.allowClients,
    defaultMaxProfile: cc.defaultMaxProfile ?? 'none',
    matchedRuleIndices: matchedConsentRules,
    cap: clientCap,
  };

  // Step 3: Device Enrollment Policy (6 built-in presets)
  let matched = false;
  let skippedReason: string | null = null;
  let devReason = '';
  const explicitSet = input.explicitEnvIds ?? null;
  const existingLinkedSet = input.existingLinkedEnvIds ?? null;

  if (preset === 'isolated') {
    skippedReason = 'device_preset_isolated';
    devReason = 'Device preset is isolated (zero environments)';
  } else if (preset === 'manual') {
    if (explicitSet && explicitSet.has(env.id)) {
      matched = true;
      devReason = `Matched explicit manual host selection (${env.label})`;
    } else if (!explicitSet && existingLinkedSet && existingLinkedSet.has(env.id)) {
      matched = true;
      devReason = `Retained existing manual host link (${env.label})`;
    } else {
      skippedReason = 'manual_preset_unselected';
      devReason = 'Device preset is manual and environment was not explicitly selected';
    }
  } else if (preset === 'core-only') {
    const sel: SelectorObject = { match: ['tier:core'], exclude: ['kind:ephemeral'] };
    if (env.lifecycle === 'ephemeral') {
      skippedReason = 'ephemeral_excluded';
      devReason = 'Ephemeral environments are excluded from core-only preset';
    } else if (!matchEnvSelector(sel, env, envTags)) {
      skippedReason = 'tier_excluded';
      devReason = `Environment tier "${env.trust_tier}" does not match core-only preset`;
    } else if (explicitSet && !explicitSet.has(env.id)) {
      skippedReason = 'explicit_filter_excluded';
      devReason = 'Environment excluded by explicit host filter';
    } else {
      matched = true;
      devReason = `Matched core-only preset (${env.label})`;
    }
  } else if (preset === 'trusted-only') {
    const sel: SelectorObject = {
      match: ['tier:core', 'tier:workstation'],
      exclude: ['kind:ephemeral'],
    };
    if (env.lifecycle === 'ephemeral') {
      skippedReason = 'ephemeral_excluded';
      devReason = 'Ephemeral environments are excluded from trusted-only preset';
    } else if (!matchEnvSelector(sel, env, envTags)) {
      skippedReason = 'tier_excluded';
      devReason = `Environment tier "${env.trust_tier}" does not match trusted-only preset`;
    } else if (explicitSet && !explicitSet.has(env.id)) {
      skippedReason = 'explicit_filter_excluded';
      devReason = 'Environment excluded by explicit host filter';
    } else {
      matched = true;
      devReason = `Matched trusted-only preset (${env.label})`;
    }
  } else if (preset === 'custom') {
    const customTargets = devCfg?.targets ?? surfaceDefaults.targets;
    if (!customTargets) {
      skippedReason = 'custom_targets_missing';
      devReason = 'Custom preset has no targets selector configured (fails closed)';
    } else if (!matchEnvSelector(customTargets, env, envTags)) {
      skippedReason = 'selector_unmatched';
      devReason = `Environment "${env.label}" did not match custom selector`;
    } else if (explicitSet && !explicitSet.has(env.id)) {
      skippedReason = 'explicit_filter_excluded';
      devReason = 'Environment excluded by explicit host filter';
    } else {
      matched = true;
      devReason = `Matched custom device selector (${env.label})`;
    }
  } else {
    // 'all-enrolled'
    const surfaceTargets = surfaceDefaults.targets ?? {
      match: ['tier:core', 'tier:workstation'],
      exclude: ['kind:ephemeral'],
    };
    if (env.lifecycle === 'ephemeral') {
      skippedReason = 'ephemeral_excluded';
      devReason = 'Ephemeral environments are excluded from all-enrolled preset';
    } else if (!matchEnvSelector(surfaceTargets, env, envTags)) {
      skippedReason = 'tier_excluded';
      devReason = `Environment "${env.label}" (${env.trust_tier}) did not match all-enrolled selector for ${device.surface}`;
    } else if (explicitSet && !explicitSet.has(env.id)) {
      skippedReason = 'explicit_filter_excluded';
      devReason = 'Environment excluded by explicit host filter';
    } else {
      matched = true;
      devReason = `Matched all-enrolled preset for ${device.surface} (${env.trust_tier})`;
    }
  }

  const deviceOffer: ClientProfileSpec = matched ? effectiveProfile : 'none';
  const devicePolicyStep: DeviceEnvExplainTrace['steps']['devicePolicy'] = {
    preset,
    fanoutMode,
    requestedProfile,
    effectiveProfile,
    matched,
    offer: deviceOffer,
    reason: devReason,
  };

  // Step 4: min_profile(deviceOffer, clientConsentCap)
  const desiredProfile = minClientProfile(deviceOffer, clientCap);
  if (desiredProfile === 'none') {
    const finalSkippedReason =
      !matched
        ? skippedReason ?? 'device_policy_unmatched'
        : !cc.allowClients
          ? 'host_client_consent_denied'
          : 'host_client_consent_none';
    const summary = !matched
      ? devReason
      : !cc.allowClients
        ? `Target host "${env.label}" clientConsent.allowClients is false`
        : `Target host "${env.label}" clientConsent capped device "${device.label}" at none`;
    return makeTrace(
      'none',
      false,
      [],
      finalSkippedReason,
      { blocked: false, reason: null },
      consentStep,
      devicePolicyStep,
      summary,
    );
  }

  // Step 5: Approval gate (applies to ALL non-none profiles when requireApproval matches!)
  const approvalReasons: string[] = [];
  const effectiveReqApproval =
    devCfg?.requireApproval !== undefined
      ? devCfg.requireApproval
      : (policy.defaults.clientDevice.requireApproval ?? null);
  const effectiveReqApprovalForFull =
    devCfg?.requireApprovalForFull !== undefined
      ? devCfg.requireApprovalForFull
      : (policy.defaults.clientDevice.requireApprovalForFull ?? null);

  if (effectiveReqApproval && matchEnvSelector(effectiveReqApproval, env, envTags)) {
    approvalReasons.push('policy_require_approval');
  }
  if (
    input.activatedByActorKind === 'agent-token' ||
    env.activated_by_kind === 'agent-token'
  ) {
    approvalReasons.push('agent_activated_host');
  }
  if (
    desiredProfile === 'full' &&
    effectiveReqApprovalForFull &&
    matchEnvSelector(effectiveReqApprovalForFull, env, envTags)
  ) {
    approvalReasons.push('policy_require_approval_for_full');
  }

  const requiresApproval = approvalReasons.length > 0;
  const cappedByConsent = CLIENT_PROFILE_RANK[clientCap] < CLIENT_PROFILE_RANK[deviceOffer];
  const baseSummary = cappedByConsent
    ? `${devReason}; capped by host clientConsent to ${desiredProfile}`
    : `${devReason} (${desiredProfile})`;
  const summary = requiresApproval
    ? `${baseSummary}; requires owner approval (${approvalReasons.join(', ')})`
    : baseSummary;

  return makeTrace(
    desiredProfile,
    requiresApproval,
    approvalReasons,
    null,
    { blocked: false, reason: null },
    consentStep,
    devicePolicyStep,
    summary,
  );
}

// ============================================================================
// Dry-Run Preview (Desired vs Actual across Axis 1 + Axis 2 + Graph DTO)
// ============================================================================

export type PreviewChangeKind = 'added' | 'removed' | 'upgraded' | 'downgraded' | 'unchanged';

export interface PreviewAxis1Delta {
  sourceEnvId: string;
  sourceLabel: string;
  targetEnvId: string;
  targetLabel: string;
  currentDesired: PeerAccessLevel;
  observedAccess: PeerAccessLevel | null;
  candidateDesired: PeerAccessLevel;
  changeKind: PreviewChangeKind;
  requiresUpgradeApproval: boolean;
  explainSummary: string;
}

export interface PreviewAxis2Delta {
  deviceId: string;
  deviceLabel: string;
  surface: DeviceSurface;
  envId: string;
  envLabel: string;
  currentState: string | null;
  currentLinkedProfile: ScopeProfile | null;
  currentDesiredProfile: ClientProfileSpec;
  candidateDesiredProfile: ClientProfileSpec;
  candidateRequiresApproval: boolean;
  changeKind: PreviewChangeKind;
  requiresUpgradeApproval: boolean;
  explainSummary: string;
}

export interface PolicyPreviewResult {
  valid: true;
  ruleCount: number;
  warnings: string[];
  canonical: MeshPolicyDocument;
  axis1: {
    summary: {
      total: number;
      added: number;
      removed: number;
      upgraded: number;
      downgraded: number;
      unchanged: number;
      upgradeApprovalCount: number;
    };
    deltas: PreviewAxis1Delta[];
  };
  axis2: {
    summary: {
      total: number;
      added: number;
      removed: number;
      upgraded: number;
      downgraded: number;
      pendingApproval: number;
      unchanged: number;
      upgradeApprovalCount: number;
    };
    deltas: PreviewAxis2Delta[];
  };
  graph: {
    envNodes: Array<{
      id: string;
      label: string;
      trustTier: TrustTier;
      status: string;
      online: boolean;
      preset: EnvPolicyPreset;
      tags: string[];
    }>;
    deviceNodes: Array<{
      id: string;
      label: string;
      surface: DeviceSurface;
      preset: DevicePolicyPreset;
      revoked: boolean;
    }>;
    envEdges: Array<{
      sourceEnvId: string;
      targetEnvId: string;
      currentAccess: PeerAccessLevel;
      candidateAccess: PeerAccessLevel;
      changeKind: PreviewChangeKind;
    }>;
    deviceEdges: Array<{
      deviceId: string;
      envId: string;
      currentProfile: ClientProfileSpec;
      candidateProfile: ClientProfileSpec;
      changeKind: PreviewChangeKind;
      requiresApproval: boolean;
    }>;
  };
}

function classifyAccessChange(
  baseline: PeerAccessLevel,
  candidate: PeerAccessLevel,
): PreviewChangeKind {
  if (baseline === candidate) return 'unchanged';
  if (baseline === 'none' && candidate !== 'none') return 'added';
  if (baseline !== 'none' && candidate === 'none') return 'removed';
  return ACCESS_RANK[candidate] > ACCESS_RANK[baseline] ? 'upgraded' : 'downgraded';
}

function classifyProfileChange(
  baseline: ClientProfileSpec,
  candidate: ClientProfileSpec,
): PreviewChangeKind {
  if (baseline === candidate) return 'unchanged';
  if (baseline === 'none' && candidate !== 'none') return 'added';
  if (baseline !== 'none' && candidate === 'none') return 'removed';
  return CLIENT_PROFILE_RANK[candidate] > CLIENT_PROFILE_RANK[baseline] ? 'upgraded' : 'downgraded';
}

export function previewPolicyDocument(input: {
  candidate: MeshPolicyDocument;
  currentPolicy: MeshPolicyDocument | null;
  ruleCount: number;
  baseWarnings?: string[];
  envs: readonly PolicyEnvView[];
  tagsByEnvId: ReadonlyMap<string, readonly string[]>;
  edgePolicies: readonly MeshEdgePolicyRecord[];
  edgeStates: readonly MeshEdgeStateRecord[];
  devices: readonly PolicyDeviceView[];
  deviceLinks: readonly DeviceEnvLinkRecord[];
  frozen: ReconcileFrozenState;
  nowMs?: number;
}): PolicyPreviewResult {
  const {
    candidate,
    currentPolicy,
    ruleCount,
    envs,
    tagsByEnvId,
    edgePolicies,
    edgeStates,
    devices,
    deviceLinks,
    frozen,
  } = input;
  const nowMs = input.nowMs ?? Date.now();
  const warnings = [...(input.baseWarnings ?? [])];

  const envIdSet = new Set(envs.map((e) => e.id));
  const deviceIdSet = new Set(devices.map((d) => d.id.toLowerCase()));

  for (const nodeId of Object.keys(candidate.nodes)) {
    if (!envIdSet.has(nodeId)) {
      warnings.push(`Stale node policy reference: environment "${nodeId}" does not exist in inventory`);
    }
  }
  for (const devId of Object.keys(candidate.devices)) {
    if (!deviceIdSet.has(devId.toLowerCase())) {
      warnings.push(`Stale device policy reference: device "${devId}" does not exist in inventory`);
    }
  }

  const edgePolicyByKey = new Map(
    edgePolicies.map((p) => [`${p.source_env_id}:${p.target_env_id}`, p]),
  );
  const edgeStateByKey = new Map(
    edgeStates.map((s) => [`${s.source_env_id}:${s.target_env_id}`, s]),
  );

  // Axis 1
  const axis1Deltas: PreviewAxis1Delta[] = [];
  const graphEnvEdges: PolicyPreviewResult['graph']['envEdges'] = [];
  const a1Summary = {
    total: 0,
    added: 0,
    removed: 0,
    upgraded: 0,
    downgraded: 0,
    unchanged: 0,
    upgradeApprovalCount: 0,
  };

  for (const source of envs) {
    for (const target of envs) {
      if (source.id === target.id) continue;
      const key = `${source.id}:${target.id}`;
      const edgePolicy = edgePolicyByKey.get(key) ?? null;
      const st = edgeStateByKey.get(key) ?? null;
      const candTrace = compileEdgeAccess({
        policy: candidate,
        source,
        target,
        tagsByEnvId,
        edgePolicy,
        peerLinksFrozen: frozen.peerLinks,
        nowMs,
      });
      const currDesired: PeerAccessLevel = currentPolicy
        ? compileEdgeAccess({
            policy: currentPolicy,
            source,
            target,
            tagsByEnvId,
            edgePolicy,
            peerLinksFrozen: frozen.peerLinks,
            nowMs,
          }).desiredAccess
        : (st?.desired_access ?? 'none');

      const observed = st?.observed_access ?? null;
      // Compare against actual observed if present, else current desired
      const baselineForDiff: PeerAccessLevel = observed ?? currDesired;
      const changeKind = classifyAccessChange(baselineForDiff, candTrace.desiredAccess);
      const requiresUpgradeApproval =
        observed !== null &&
        observed !== 'none' &&
        candTrace.desiredAccess !== 'none' &&
        ACCESS_RANK[candTrace.desiredAccess] > ACCESS_RANK[observed];

      a1Summary.total += 1;
      a1Summary[changeKind] += 1;
      if (requiresUpgradeApproval) a1Summary.upgradeApprovalCount += 1;

      if (changeKind !== 'unchanged' || candTrace.desiredAccess !== 'none' || baselineForDiff !== 'none') {
        axis1Deltas.push({
          sourceEnvId: source.id,
          sourceLabel: source.label,
          targetEnvId: target.id,
          targetLabel: target.label,
          currentDesired: currDesired,
          observedAccess: observed,
          candidateDesired: candTrace.desiredAccess,
          changeKind,
          requiresUpgradeApproval,
          explainSummary: candTrace.summary,
        });
        graphEnvEdges.push({
          sourceEnvId: source.id,
          targetEnvId: target.id,
          currentAccess: baselineForDiff,
          candidateAccess: candTrace.desiredAccess,
          changeKind,
        });
      }
    }
  }

  // Axis 2
  const linksByDeviceEnv = new Map(deviceLinks.map((l) => [`${l.device_id}:${l.env_id}`, l]));
  const existingLinkedByDevice = new Map<string, Set<string>>();
  for (const l of deviceLinks) {
    if (l.state === 'LINKED' || l.state === 'PENDING_SYNC' || l.state === 'OFFLINE_WAIT') {
      let s = existingLinkedByDevice.get(l.device_id);
      if (!s) {
        s = new Set<string>();
        existingLinkedByDevice.set(l.device_id, s);
      }
      s.add(l.env_id);
    }
  }

  const axis2Deltas: PreviewAxis2Delta[] = [];
  const graphDeviceEdges: PolicyPreviewResult['graph']['deviceEdges'] = [];
  const a2Summary = {
    total: 0,
    added: 0,
    removed: 0,
    upgraded: 0,
    downgraded: 0,
    pendingApproval: 0,
    unchanged: 0,
    upgradeApprovalCount: 0,
  };

  for (const device of devices) {
    const linkedSet = existingLinkedByDevice.get(device.id) ?? null;
    for (const env of envs) {
      const existing = linksByDeviceEnv.get(`${device.id}:${env.id}`) ?? null;
      const candTrace = compileDeviceEnvAccess({
        policy: candidate,
        device,
        env,
        tagsByEnvId,
        frozen,
        existingLinkedEnvIds: linkedSet,
      });
      const currentProfile: ClientProfileSpec =
        existing?.linked_profile ??
        (existing && (existing.state === 'PENDING_SYNC' || existing.state === 'OFFLINE_WAIT')
          ? existing.desired_profile
          : 'none');
      const changeKind = classifyProfileChange(currentProfile, candTrace.desiredProfile);
      const requiresUpgradeApproval =
        existing?.linked_profile !== null &&
        existing?.linked_profile !== undefined &&
        candTrace.desiredProfile !== 'none' &&
        CLIENT_PROFILE_RANK[candTrace.desiredProfile] > CLIENT_PROFILE_RANK[existing.linked_profile];

      a2Summary.total += 1;
      a2Summary[changeKind] += 1;
      if (candTrace.desiredProfile !== 'none' && candTrace.requiresApproval) {
        a2Summary.pendingApproval += 1;
      }
      if (requiresUpgradeApproval) a2Summary.upgradeApprovalCount += 1;

      if (
        changeKind !== 'unchanged' ||
        candTrace.desiredProfile !== 'none' ||
        currentProfile !== 'none'
      ) {
        axis2Deltas.push({
          deviceId: device.id,
          deviceLabel: device.label,
          surface: device.surface,
          envId: env.id,
          envLabel: env.label,
          currentState: existing?.state ?? null,
          currentLinkedProfile: existing?.linked_profile ?? null,
          currentDesiredProfile: existing?.desired_profile ?? 'none',
          candidateDesiredProfile: candTrace.desiredProfile,
          candidateRequiresApproval: candTrace.requiresApproval,
          changeKind,
          requiresUpgradeApproval,
          explainSummary: candTrace.summary,
        });
        graphDeviceEdges.push({
          deviceId: device.id,
          envId: env.id,
          currentProfile,
          candidateProfile: candTrace.desiredProfile,
          changeKind,
          requiresApproval: candTrace.requiresApproval,
        });
      }
    }
  }

  return {
    valid: true,
    ruleCount,
    warnings,
    canonical: candidate,
    axis1: { summary: a1Summary, deltas: axis1Deltas },
    axis2: { summary: a2Summary, deltas: axis2Deltas },
    graph: {
      envNodes: envs.map((e) => ({
        id: e.id,
        label: e.label,
        trustTier: e.trust_tier,
        status: e.status,
        online: e.online === 1,
        preset: resolveEffectiveNodePolicy(candidate, e).preset,
        tags: [...(tagsByEnvId.get(e.id) ?? [])],
      })),
      deviceNodes: devices.map((d) => ({
        id: d.id,
        label: d.label,
        surface: d.surface,
        preset: candidate.devices[d.id.toLowerCase()]?.preset ?? d.policy_preset,
        revoked: d.revoked_at !== null,
      })),
      envEdges: graphEnvEdges,
      deviceEdges: graphDeviceEdges,
    },
  };
}
