/**
 * Single source of truth for SimMock template autocomplete & suggestion matching.
 *
 * Source location: `simmock-core/shared_frontend/templateSuggestEngine.ts`
 * Synced to `simmock-server` & `simmock-desktop` via `scripts/sync-suggest-engine.mjs`.
 *
 * Hard constraints:
 * - Zero runtime imports (runs cleanly in Node `--experimental-strip-types`, Vite, and Vitest);
 * - Zero hardcoded CJK characters (all UI text resolves via `detailKey` in host i18n);
 * - Every completion item whose Monaco `range` covers a prefixed expression (`env.`, `vars.`,
 *   `vars.<set_slug>.`, `faker.`, `faker_jp.`, `request.`, etc.) MUST set `filterText` starting
 *   with the exact typed prefix.
 */

export type VarSuggestionKind =
  | 'env'
  | 'global'
  | 'var_set'
  | 'context'
  | 'faker'
  | 'function'
  | 'preset'

export type VarSuggestMode = 'request' | 'mock'

export type VarSuggestScene =
  | 'mock_body'
  | 'mock_text'
  | 'match_condition'
  | 'outbound_request'
  | 'outbound_json'
  | 'bank_step'
  | 'api_step'
  | 'bank_var'
  | 'assertion'
  | 'load_test'

export interface SceneCapabilities {
  allowRequestCtx: boolean
  allowDeterministicFns: boolean
  allowRandomFns: boolean
  allowFaker: boolean
  allowHttpFns: boolean
  allowDirectives: boolean
}

export const HTTP_FN_NAMES: ReadonlySet<string> = new Set([
  'http_request',
  'http_get',
  'http_post',
  'http_try',
  'http_require',
])

export const RANDOM_FN_NAMES: ReadonlySet<string> = new Set([
  'random_int',
  'random_float',
  'random_str',
  'random_choice',
  'random_sample',
  'random_bool',
  'random_weighted',
  'uuid',
  'uuid_short',
  'snowflake',
  'incr',
])

export const SCENE_CAPABILITIES: Record<VarSuggestScene, SceneCapabilities> = {
  mock_body: {
    allowRequestCtx: true,
    allowDeterministicFns: true,
    allowRandomFns: true,
    allowFaker: true,
    allowHttpFns: true,
    allowDirectives: true,
  },
  mock_text: {
    allowRequestCtx: true,
    allowDeterministicFns: true,
    allowRandomFns: true,
    allowFaker: true,
    allowHttpFns: true,
    allowDirectives: false,
  },
  match_condition: {
    allowRequestCtx: true,
    allowDeterministicFns: true,
    allowRandomFns: false,
    allowFaker: false,
    allowHttpFns: false,
    allowDirectives: false,
  },
  outbound_request: {
    allowRequestCtx: false,
    allowDeterministicFns: true,
    allowRandomFns: true,
    allowFaker: true,
    allowHttpFns: true,
    allowDirectives: false,
  },
  outbound_json: {
    allowRequestCtx: false,
    allowDeterministicFns: true,
    allowRandomFns: true,
    allowFaker: true,
    allowHttpFns: true,
    allowDirectives: true,
  },
  bank_step: {
    allowRequestCtx: false,
    allowDeterministicFns: true,
    allowRandomFns: true,
    allowFaker: true,
    allowHttpFns: false,
    allowDirectives: false,
  },
  api_step: {
    allowRequestCtx: true,
    allowDeterministicFns: true,
    allowRandomFns: true,
    allowFaker: true,
    allowHttpFns: false,
    allowDirectives: false,
  },
  bank_var: {
    allowRequestCtx: false,
    allowDeterministicFns: true,
    allowRandomFns: true,
    allowFaker: true,
    allowHttpFns: false,
    allowDirectives: false,
  },
  assertion: {
    allowRequestCtx: false,
    allowDeterministicFns: true,
    allowRandomFns: false,
    allowFaker: false,
    allowHttpFns: false,
    allowDirectives: false,
  },
  load_test: {
    allowRequestCtx: false,
    allowDeterministicFns: true,
    allowRandomFns: true,
    allowFaker: true,
    allowHttpFns: false,
    allowDirectives: false,
  },
}

export type MonacoItemKind = 'Function' | 'Field' | 'Variable' | 'Keyword' | 'Value'

export type TriggerKind = 'braced' | 'bare' | 'directive_key' | 'static' | 'none'

export interface VarSuggestEnvEntry {
  key: string
  envName?: string
  description?: string | null
  valuePreview?: string | null
  isSecret?: boolean
}

export interface VarSuggestBankEntry {
  name: string
  description?: string | null
  source?: string | null
  valuePreview?: string | null
  isSecret?: boolean
}

export interface VarSuggestSetEntry {
  slug: string
  name: string
  isBuiltin?: boolean
  description?: string | null
  variables: VarSuggestBankEntry[]
}

export interface VarSuggestFnEntry {
  name: string
  signature?: string
  description?: string
  description_en?: string
  name_en?: string
  signature_en?: string
  returns?: string
  example?: string
  category?: string
  cn_only?: boolean
  default_args?: string | null
}

export interface FakerLocaleNamespace {
  short: string
  full: string
  code: string
  cnOnlyAllowed: boolean
  aliases: string[]
  detailKey: string
}

export interface DirectiveDocEntry {
  key: string
  signature: string
  descriptionKey: string
}

export interface RequestPropEntry {
  name: string
  detailKey: string
}

export interface UnifiedSuggestionItem {
  id: string
  label: string
  /** Pure expression text (without `${}` wrapper for template items, or raw value for presets/directives). */
  insertText: string
  /** Ready-to-use Monaco CompletionItem `insertText` (supports snippet placeholders & `${...}` wrapping for bare `$`). */
  monacoInsertText: string
  monacoIsSnippet: boolean
  /** Always starts with the exact text inside Monaco's replacement range so client filtering never drops hits. */
  filterText: string
  kind: VarSuggestionKind
  monacoKind: MonacoItemKind
  detail?: string
  detailKey?: string
  documentation?: string
  signature?: string
  isSecret?: boolean
  hasArgs?: boolean
  defaultArgs?: string
  keepOpen?: boolean
  retriggerSuggest?: boolean
  isPreset?: boolean
  sortText?: string
  /** Extra note when an alias prefix (e.g. `faker_jp.`) is auto-corrected to canonical (`faker_ja.`). */
  correctedFromAlias?: boolean
  /** Optional custom description text overrides (used by Monaco documentation markdown). */
  example?: string
  returns?: string
}

export interface TemplateSuggestRequest {
  beforeCaret: string
  afterCaret?: string
  mode?: VarSuggestMode
  scene?: VarSuggestScene
  capabilities?: Partial<SceneCapabilities>
  includeFlatVars?: boolean
  includeEnvVars?: boolean
  envVars?: VarSuggestEnvEntry[]
  globalVars?: VarSuggestBankEntry[]
  varSets: VarSuggestSetEntry[]
  functions: VarSuggestFnEntry[]
  locale?: string
  staticSuggestions?: string[]
  allowStatic?: boolean
  templateSuggest?: boolean
  maxResults?: number
  isMonaco?: boolean
}

export interface TemplateSuggestResult {
  trigger: TriggerKind
  /** Typed fragment inside `${...}`, after bare `$`, or raw directive/static query. */
  fragment: string
  /** Number of characters immediately before the caret covered by the replacement range. */
  replaceLen: number
  /** When inside a `vars.<set_slug>.<typed>` member lookup in Monaco. */
  isVarsMemberLevel?: boolean
  /** When inside an `env.<typed>` member lookup in Monaco. */
  isEnvMemberLevel?: boolean
  items: UnifiedSuggestionItem[]
}

export interface VarSpan {
  open: number
  innerStart: number
  innerEnd: number
  end: number
  inner: string
  closed: boolean
}

export interface ResolvedVarPreview {
  expr: string
  kind: 'env' | 'global' | 'var_set' | 'context' | 'faker' | 'function' | 'unknown'
  sourceLabel?: string
  value?: string | null
  isSecret?: boolean
  detail?: string
}

export interface FakerNamespaceMatch {
  /** Canonical engine prefix (always valid in `simmock-template`, e.g. `faker_ja.`). */
  prefix: string
  /** Exact prefix typed by the user (e.g. `faker_jp.`). */
  matchedPrefix: string
  /** Lowercase fragment typed after the dot. */
  suffix: string
  cnOnlyAllowed: boolean
  correctedFromAlias: boolean
}

export const DEFAULT_MAX_SUGGESTIONS = 40

const BRACED_FRAGMENT_RE = /\$\{([\p{ID_Start}_$][\p{ID_Continue}$.]*)?$/u
const BARE_DOLLAR_FRAGMENT_RE = /(^|[^$])\$([\p{ID_Start}_][\p{ID_Continue}$.]*)?$/u
const VALID_FN_NAME_RE = /^[A-Za-z_][\w.]*$/
const DOC_PLACEHOLDER_RE = /(^|\.)x$/
const INSERTABLE_FN_RE = /^[A-Za-z_$][\w$]*(\.[A-Za-z_$][\w$]*)*$/
const VALID_SET_SLUG_RE = /^[a-z_][a-z0-9_]*$/

/** Reserved variable set slugs mirroring `BANK_SET_RESERVED_SLUGS` in `simmock-protocol`. */
export const RESERVED_VAR_SET_SLUGS: ReadonlySet<string> = new Set([
  'env',
  'scenario',
  'interface',
  'api',
  'mock',
  'auth',
  'request',
  'req',
])

export const REQUEST_CONTEXT_PROPS: ReadonlyArray<RequestPropEntry> = [
  { name: 'method', detailKey: 'tplProvider.propMethod' },
  { name: 'path', detailKey: 'tplProvider.propPath' },
  { name: 'headers', detailKey: 'tplProvider.propHeaders' },
  { name: 'query', detailKey: 'tplProvider.propQuery' },
  { name: 'path_params', detailKey: 'tplProvider.propPathParams' },
  { name: 'body', detailKey: 'tplProvider.propBody' },
  { name: 'raw_body', detailKey: 'tplProvider.propRawBody' },
  { name: 'form', detailKey: 'tplProvider.propForm' },
  { name: 'client_ip', detailKey: 'tplProvider.propClientIp' },
]

export const DIRECTIVE_DOCS: ReadonlyArray<DirectiveDocEntry> = [
  {
    key: '$if',
    signature: '"$if": "<expr>", "$then": <node>, "$else": <node>',
    descriptionKey: 'tplProvider.directiveIf',
  },
  {
    key: '$then',
    signature: '"$then": <node>',
    descriptionKey: 'tplProvider.directiveThen',
  },
  {
    key: '$else',
    signature: '"$else": <node>',
    descriptionKey: 'tplProvider.directiveElse',
  },
  {
    key: '$set',
    signature: '"$set": { "name": <value>, ... }',
    descriptionKey: 'tplProvider.directiveSet',
  },
  {
    key: '$switch',
    signature: '"$switch": "<expr>", "cases": { "<k>": <node> }, "$default": <node>',
    descriptionKey: 'tplProvider.directiveSwitch',
  },
  {
    key: '$default',
    signature: '"$default": <node>',
    descriptionKey: 'tplProvider.directiveDefault',
  },
  {
    key: '$raw',
    signature: '"$raw": <node>',
    descriptionKey: 'tplProvider.directiveRaw',
  },
]

export const CN_ONLY_FAKER_FALLBACK: ReadonlySet<string> = new Set([
  'id_card_cn',
  'bank_card_cn',
  'plate_cn',
  'uscc',
  'mobile',
])

export const FAKER_LOCALE_NAMESPACES: ReadonlyArray<FakerLocaleNamespace> = [
  {
    short: 'faker_zh.',
    full: 'faker_zh_cn.',
    code: 'zh_CN',
    cnOnlyAllowed: true,
    aliases: ['faker_cn', 'faker_zh_cn', 'zh_cn'],
    detailKey: 'varInput.fakerLocaleZh',
  },
  {
    short: 'faker_zh_tw.',
    full: 'faker_zh_tw.',
    code: 'zh_TW',
    cnOnlyAllowed: false,
    aliases: ['faker_tw', 'faker_hk', 'zh_tw'],
    detailKey: 'varInput.fakerLocaleZhTw',
  },
  {
    short: 'faker_en.',
    full: 'faker_en.',
    code: 'en',
    cnOnlyAllowed: false,
    aliases: ['faker_english'],
    detailKey: 'varInput.fakerLocaleEn',
  },
  {
    short: 'faker_en_us.',
    full: 'faker_en_us.',
    code: 'en_US',
    cnOnlyAllowed: false,
    aliases: ['faker_us', 'en_us'],
    detailKey: 'varInput.fakerLocaleEnUs',
  },
  {
    short: 'faker_en_gb.',
    full: 'faker_en_gb.',
    code: 'en_GB',
    cnOnlyAllowed: false,
    aliases: ['faker_gb', 'faker_uk', 'en_gb'],
    detailKey: 'varInput.fakerLocaleEnGb',
  },
  {
    short: 'faker_ja.',
    full: 'faker_ja_jp.',
    code: 'ja_JP',
    cnOnlyAllowed: false,
    aliases: ['faker_jp', 'faker_ja_jp', 'ja_jp'],
    detailKey: 'varInput.fakerLocaleJa',
  },
  {
    short: 'faker_ko.',
    full: 'faker_ko_kr.',
    code: 'ko_KR',
    cnOnlyAllowed: false,
    aliases: ['faker_kr', 'faker_ko_kr', 'ko_kr'],
    detailKey: 'varInput.fakerLocaleKo',
  },
  {
    short: 'faker_de.',
    full: 'faker_de_de.',
    code: 'de_DE',
    cnOnlyAllowed: false,
    aliases: ['faker_de_de', 'de_de'],
    detailKey: 'varInput.fakerLocaleDe',
  },
  {
    short: 'faker_fr.',
    full: 'faker_fr_fr.',
    code: 'fr_FR',
    cnOnlyAllowed: false,
    aliases: ['faker_fr_fr', 'fr_fr'],
    detailKey: 'varInput.fakerLocaleFr',
  },
  {
    short: 'faker_es.',
    full: 'faker_es_es.',
    code: 'es_ES',
    cnOnlyAllowed: false,
    aliases: ['faker_es_es', 'es_es'],
    detailKey: 'varInput.fakerLocaleEs',
  },
  {
    short: 'faker_pt.',
    full: 'faker_pt_br.',
    code: 'pt_BR',
    cnOnlyAllowed: false,
    aliases: ['faker_br', 'faker_pt_br', 'pt_br'],
    detailKey: 'varInput.fakerLocalePt',
  },
  {
    short: 'faker_ru.',
    full: 'faker_ru_ru.',
    code: 'ru_RU',
    cnOnlyAllowed: false,
    aliases: ['faker_ru_ru', 'ru_ru'],
    detailKey: 'varInput.fakerLocaleRu',
  },
]

/** Fallback default arguments table (authoritative source is `fn.default_args` from `simmock-core`). */
export const FN_DEFAULT_ARGS: Readonly<Record<string, string>> = {
  random_int: '1, 100',
  random_float: '0, 1',
  random_str: '8',
  random_choice: "['a', 'b']",
  random_sample: "['a', 'b', 'c'], 2",
  random_weighted: "[{'value': 'a', 'weight': 1}]",
  incr: "'seq'",
  date_format: "now(), '%Y-%m-%d'",
  date_parse: "'2026-01-01', '%Y-%m-%d'",
  date_add: 'now(), 3600',
  md5: "'hello'",
  sha1: "'hello'",
  sha256: "'hello'",
  base64_encode: "'hello'",
  base64_decode: "'aGVsbG8='",
  url_encode: "'hello world'",
  url_decode: "'hello%20world'",
  hex_encode: "'hello'",
  hex_decode: "'68656c6c6f'",
  jwt_sign: "{'sub': '1'}, 'secret'",
  jwt_decode: "'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig'",
  json_dumps: "{'a': 1}",
  json_parse: '\'{"a":1}\'',
  default: "vars.global.key, 'fallback'",
  len: "'hello'",
  range: '0, 5',
  sum: '[1, 2, 3]',
  max: '[1, 2, 3]',
  min: '[1, 2, 3]',
  http_get: "'https://example.com'",
  http_post: "'https://example.com', {}",
  http_request: "{'method': 'GET', 'url': 'https://example.com'}",
  http_try: "{'method': 'GET', 'url': 'https://example.com'}",
  http_require: "{'method': 'GET', 'url': 'https://example.com'}",
}

export function escapeMonacoSnippet(value: string): string {
  return value.replace(/\\/g, '\\\\').replace(/\$/g, '\\$').replace(/\}/g, '\\}')
}

/**
 * Matches `faker.` as well as all 12 locale namespaces (short, full, and common aliases like `faker_jp.`).
 * Alias prefixes are mapped to their canonical engine namespace so selected completions always execute.
 */
export function matchFakerNamespacePrefix(rawLower: string): FakerNamespaceMatch | null {
  const lower = (rawLower || '').toLowerCase()
  if (lower.startsWith('faker.')) {
    return {
      prefix: 'faker.',
      matchedPrefix: 'faker.',
      suffix: lower.slice('faker.'.length),
      cnOnlyAllowed: true,
      correctedFromAlias: false,
    }
  }
  for (const entry of FAKER_LOCALE_NAMESPACES) {
    if (lower.startsWith(entry.short)) {
      return {
        prefix: entry.short,
        matchedPrefix: entry.short,
        suffix: lower.slice(entry.short.length),
        cnOnlyAllowed: entry.cnOnlyAllowed,
        correctedFromAlias: false,
      }
    }
    if (entry.full !== entry.short && lower.startsWith(entry.full)) {
      return {
        prefix: entry.full,
        matchedPrefix: entry.full,
        suffix: lower.slice(entry.full.length),
        cnOnlyAllowed: entry.cnOnlyAllowed,
        correctedFromAlias: false,
      }
    }
    for (const alias of entry.aliases) {
      const normalized = alias.endsWith('.') ? alias : `${alias}.`
      if (normalized === entry.short || normalized === entry.full) continue
      if (lower.startsWith(normalized)) {
        return {
          prefix: entry.short,
          matchedPrefix: normalized,
          suffix: lower.slice(normalized.length),
          cnOnlyAllowed: entry.cnOnlyAllowed,
          correctedFromAlias: true,
        }
      }
    }
  }
  return null
}

/**
 * Detects whether the caret sits right inside a JSON object directive key like `"$` or `"$i`
 * (and explicitly NOT inside `"${...`).
 */
export function isJsonDirectiveKeyPos(beforeCaret: string, afterCaret = ''): boolean {
  const pre = beforeCaret || ''
  if (!/"\$[\p{ID_Start}_]*$/u.test(pre)) return false
  if (/^"\s*:/.test(afterCaret)) return true
  return /(?:^|[{,\n\r])\s*"\$[\p{ID_Start}_]*$/u.test(pre)
}

/**
 * Checks whether the caret sits inside an unclosed `${...` fragment or bare `$...` trigger.
 */
export function typedTemplateFragment(beforeCaret: string): string | null {
  const src = beforeCaret || ''
  const braced = BRACED_FRAGMENT_RE.exec(src)
  if (braced) return braced[1] ?? ''
  const bare = BARE_DOLLAR_FRAGMENT_RE.exec(src)
  if (bare) return bare[2] ?? ''
  return null
}

/**
 * Auto-closes `${` into `${|}` when a single `{` is typed immediately after `$`.
 */
export function autoCloseTemplateBrace(
  prevText: string,
  nextText: string,
  caretAfterInput: number,
): { text: string; caret: number } | null {
  const prev = prevText || ''
  const next = nextText || ''
  if (next.length !== prev.length + 1) return null
  if (!Number.isFinite(caretAfterInput) || caretAfterInput < 2 || caretAfterInput > next.length) {
    return null
  }
  if (next[caretAfterInput - 1] !== '{' || next[caretAfterInput - 2] !== '$') return null
  if (prev.slice(0, caretAfterInput - 1) !== next.slice(0, caretAfterInput - 1)) return null
  if (prev.slice(caretAfterInput - 1) !== next.slice(caretAfterInput)) return null
  if (next[caretAfterInput] === '}') return null
  return {
    text: next.slice(0, caretAfterInput) + '}' + next.slice(caretAfterInput),
    caret: caretAfterInput,
  }
}

function localizedDoc(fn: VarSuggestFnEntry, locale: string | undefined): string | undefined {
  const isEn = Boolean(locale?.toLowerCase().startsWith('en'))
  if (isEn && fn.description_en && fn.description_en.trim()) {
    return fn.description_en
  }
  if (fn.description && fn.description.trim()) {
    return fn.description
  }
  return undefined
}

function fnDisplayName(fn: VarSuggestFnEntry, locale: string | undefined): string {
  const isEn = Boolean(locale?.toLowerCase().startsWith('en'))
  if (isEn && fn.name_en && fn.name_en.trim()) return fn.name_en
  return fn.name
}

function fnDisplaySignature(fn: VarSuggestFnEntry, locale: string | undefined): string | undefined {
  const isEn = Boolean(locale?.toLowerCase().startsWith('en'))
  if (isEn && fn.signature_en && fn.signature_en.trim()) return fn.signature_en
  return fn.signature || undefined
}

function fnHasRequiredArgs(signature: string | undefined): boolean {
  if (!signature) return false
  const match = /\(([^)]*)\)/.exec(signature)
  if (!match) return false
  return match[1]
    .split(',')
    .map((part) => part.trim())
    .some((part) => part.length > 0 && !part.endsWith('?'))
}

function resolveDefaultArgs(fn: VarSuggestFnEntry): string | undefined {
  if (fn.default_args !== undefined) {
    return fn.default_args && fn.default_args.trim().length > 0 ? fn.default_args : undefined
  }
  return FN_DEFAULT_ARGS[fn.name.trim()]
}

function buildCallParts(
  exprName: string,
  signature: string | undefined,
  defaultArgs: string | undefined,
  isBareDollar: boolean,
): { insertText: string; monacoInsertText: string; monacoIsSnippet: boolean; hasCallParens: boolean } {
  const insertable = INSERTABLE_FN_RE.test(exprName)
  const hasCallParens = insertable && Boolean(signature?.includes('('))
  if (!insertable) {
    return {
      insertText: exprName,
      monacoInsertText: exprName,
      monacoIsSnippet: false,
      hasCallParens: false,
    }
  }
  if (!hasCallParens) {
    return {
      insertText: exprName,
      monacoInsertText: isBareDollar ? `\${${exprName}}` : exprName,
      monacoIsSnippet: false,
      hasCallParens: false,
    }
  }

  const pureCall = defaultArgs ? `${exprName}(${defaultArgs})` : `${exprName}()`
  const innerSnippet = defaultArgs ? `\${1:${escapeMonacoSnippet(defaultArgs)}}` : '$0'
  const monacoCall = isBareDollar
    ? `\\\${${exprName}(${innerSnippet})}`
    : `${exprName}(${innerSnippet})`
  return {
    insertText: pureCall,
    monacoInsertText: monacoCall,
    monacoIsSnippet: true,
    hasCallParens: true,
  }
}

function wrapExprForMonaco(
  expr: string,
  isBareDollar: boolean,
  keepOpen: boolean,
): { monacoInsertText: string; monacoIsSnippet: boolean } {
  if (!isBareDollar) {
    return { monacoInsertText: expr, monacoIsSnippet: false }
  }
  if (keepOpen) {
    return { monacoInsertText: `\\\${${escapeMonacoSnippet(expr)}$0}`, monacoIsSnippet: true }
  }
  return { monacoInsertText: `\${${expr}}`, monacoIsSnippet: false }
}

function scoreMatch(candidate: string, needleLower: string): number {
  if (!needleLower) return 1
  const lower = candidate.toLowerCase()
  if (lower === needleLower) return 0
  if (lower.startsWith(needleLower)) return 1
  if (lower.includes(needleLower)) return 2
  return -1
}

function rankAndSlice(
  items: UnifiedSuggestionItem[],
  needleLower: string,
  matchKeys: (item: UnifiedSuggestionItem) => string[],
  maxResults: number,
): UnifiedSuggestionItem[] {
  const seen = new Set<string>()
  const scored: Array<{ item: UnifiedSuggestionItem; score: number; order: number }> = []
  for (let i = 0; i < items.length; i += 1) {
    const item = items[i]
    if (seen.has(item.id)) continue
    seen.add(item.id)
    let best = -1
    for (const key of matchKeys(item)) {
      const s = scoreMatch(key, needleLower)
      if (s >= 0 && (best < 0 || s < best)) best = s
    }
    if (best < 0) continue
    scored.push({ item, score: best, order: i })
  }
  scored.sort((a, b) => a.score - b.score || a.order - b.order)
  return maxResults > 0 ? scored.slice(0, maxResults).map((e) => e.item) : scored.map((e) => e.item)
}

function buildStaticItems(value: string, candidates: string[], maxResults: number): UnifiedSuggestionItem[] {
  if (!candidates.length) return []
  const needle = (value || '').trim().toLowerCase()
  const items: UnifiedSuggestionItem[] = candidates
    .map((c) => c.trim())
    .filter((c) => c.length > 0)
    .map((c) => ({
      id: `preset:${c}`,
      label: c,
      insertText: c,
      monacoInsertText: c,
      monacoIsSnippet: false,
      filterText: c,
      kind: 'preset' as const,
      monacoKind: 'Value' as const,
      isPreset: true,
    }))
  const matched = rankAndSlice(items, needle, (it) => [it.label], maxResults)
  if (matched.length === 1 && needle && matched[0].label.toLowerCase() === needle) {
    return []
  }
  return matched
}

export function resolveStaticSuggestions(value: string, candidates: string[]): UnifiedSuggestionItem[] {
  return buildStaticItems(value, candidates, DEFAULT_MAX_SUGGESTIONS)
}

function buildDirectiveKeyItems(typed: string): UnifiedSuggestionItem[] {
  const qLower = (typed || '').toLowerCase()
  return DIRECTIVE_DOCS.filter(
    (doc) => !qLower || doc.key.slice(1).toLowerCase().startsWith(qLower),
  ).map((doc) => ({
    id: `directive:${doc.key}`,
    label: doc.key,
    insertText: doc.key,
    monacoInsertText: doc.key,
    monacoIsSnippet: false,
    filterText: doc.key,
    kind: 'context' as const,
    monacoKind: 'Keyword' as const,
    detailKey: doc.descriptionKey,
    signature: doc.signature,
    documentation: doc.signature,
    sortText: `00_${doc.key}`,
  }))
}

function resolveEffectiveVarSets(
  varSets: ReadonlyArray<VarSuggestSetEntry> | undefined,
  globalVars: ReadonlyArray<VarSuggestBankEntry> | undefined,
): VarSuggestSetEntry[] {
  const out: VarSuggestSetEntry[] = []
  const seen = new Set<string>()
  for (const set of varSets ?? []) {
    const slug = (set.slug || '').trim()
    if (!slug || !VALID_SET_SLUG_RE.test(slug) || RESERVED_VAR_SET_SLUGS.has(slug)) continue
    if (seen.has(slug)) continue
    seen.add(slug)
    out.push({
      slug,
      name: set.name || slug,
      isBuiltin: Boolean(set.isBuiltin || slug === 'global'),
      description: set.description ?? null,
      variables: Array.isArray(set.variables) ? set.variables : [],
    })
  }
  if (!seen.has('global') && globalVars && globalVars.length > 0) {
    out.unshift({
      slug: 'global',
      name: 'global',
      isBuiltin: true,
      description: null,
      variables: [...globalVars],
    })
  }
  return out
}

function buildEnvItems(
  envVars: VarSuggestEnvEntry[],
  isBareDollar: boolean,
  isMonacoMemberLabel = false,
): UnifiedSuggestionItem[] {
  return envVars.map((v) => {
    const expr = `env.${v.key}`
    const monaco = wrapExprForMonaco(expr, isBareDollar, false)
    const isSecret = Boolean(v.isSecret)
    return {
      id: `env:${expr}`,
      label: isMonacoMemberLabel ? v.key : expr,
      insertText: expr,
      monacoInsertText: monaco.monacoInsertText,
      monacoIsSnippet: monaco.monacoIsSnippet,
      // MUST keep `env.` prefix so Monaco never filters out hits when range covers `env.`.
      filterText: isBareDollar ? `$${expr}` : expr,
      kind: 'env' as const,
      monacoKind: 'Variable' as const,
      detail: isSecret ? v.envName : (v.valuePreview ?? v.description ?? v.envName),
      ...(isSecret ? { detailKey: 'varInput.secretMasked' } : {}),
      isSecret,
      sortText: `00_${v.key}`,
    }
  })
}

function buildSetVarItems(
  set: VarSuggestSetEntry,
  isBareDollar: boolean,
  labelOverrideNameOnly = false,
): UnifiedSuggestionItem[] {
  const prefix = `vars.${set.slug}.`
  const isGlobal = set.slug === 'global'
  const kind: VarSuggestionKind = isGlobal ? 'global' : 'var_set'
  return set.variables.map((v) => {
    const fullExpr = `${prefix}${v.name}`
    const insertExpr = labelOverrideNameOnly ? v.name : fullExpr
    const monaco = wrapExprForMonaco(fullExpr, isBareDollar, false)
    const isSecret = Boolean(v.isSecret)
    return {
      id: `${kind}:${fullExpr}`,
      label: labelOverrideNameOnly ? v.name : fullExpr,
      insertText: insertExpr,
      monacoInsertText: labelOverrideNameOnly ? v.name : monaco.monacoInsertText,
      monacoIsSnippet: labelOverrideNameOnly ? false : monaco.monacoIsSnippet,
      filterText: labelOverrideNameOnly ? v.name : isBareDollar ? `$${fullExpr}` : fullExpr,
      kind,
      monacoKind: 'Variable' as const,
      detail: isSecret ? undefined : (v.description?.trim() || v.valuePreview || undefined),
      detailKey: isSecret
        ? 'varInput.secretMasked'
        : isGlobal
          ? v.source === 'auto'
            ? 'tplCompletion.globalFromWriteback'
            : 'tplCompletion.globalPlain'
          : 'tplCompletion.varSetVarDetail',
      isSecret,
      sortText: `${v.source === 'auto' ? '1' : '0'}_${v.name}`,
    }
  })
}

function buildVarsSetNamespaceItems(
  varSets: ReadonlyArray<VarSuggestSetEntry>,
  isBareDollar: boolean,
  monacoNsOnly: boolean,
  needsLeadingDot: boolean,
): UnifiedSuggestionItem[] {
  return varSets.map((set) => {
    const fullNs = `vars.${set.slug}.`
    const isGlobal = set.slug === 'global'
    const label = monacoNsOnly ? set.slug : fullNs
    const insertExpr = monacoNsOnly ? (needsLeadingDot ? `.${set.slug}` : set.slug) : fullNs
    const monaco = monacoNsOnly
      ? { monacoInsertText: insertExpr, monacoIsSnippet: false }
      : wrapExprForMonaco(fullNs, isBareDollar, true)
    const customDetail = isGlobal
      ? undefined
      : (set.description?.trim() || (set.name && set.name !== set.slug ? set.name : undefined))
    return {
      id: `ns:${fullNs}`,
      label,
      insertText: insertExpr,
      monacoInsertText: monaco.monacoInsertText,
      monacoIsSnippet: monaco.monacoIsSnippet,
      filterText: monacoNsOnly ? set.slug : isBareDollar ? `$${fullNs}` : fullNs,
      kind: 'context' as const,
      monacoKind: 'Field' as const,
      ...(customDetail ? { detail: customDetail } : {}),
      detailKey: isGlobal ? 'tplCompletion.nsGlobalDetail' : 'tplCompletion.nsVarSetDetail',
      documentation: isGlobal ? 'tplCompletion.nsGlobalDoc' : 'tplCompletion.nsVarSetDoc',
      keepOpen: true,
      retriggerSuggest: !monacoNsOnly,
      sortText: `${set.isBuiltin || isGlobal ? '0' : '1'}_${set.slug}`,
    }
  })
}

function buildRootContextItems(
  isBareDollar: boolean,
  caps: SceneCapabilities,
  includeEnvCtx: boolean,
): UnifiedSuggestionItem[] {
  const entries: Array<{ expr: string; detailKey: string; keepOpen: boolean; sortText: string }> = []
  if (includeEnvCtx) {
    entries.push({ expr: 'env.', detailKey: 'tplProvider.ctxEnv', keepOpen: true, sortText: '09_env' })
  }
  entries.push({ expr: 'vars.', detailKey: 'tplProvider.ctxVars', keepOpen: true, sortText: '10_vars' })
  if (caps.allowRequestCtx) {
    entries.push({ expr: 'request.', detailKey: 'tplProvider.ctxRequest', keepOpen: true, sortText: '11_request' })
  }
  entries.push({ expr: 'path', detailKey: 'tplProvider.ctxPath', keepOpen: false, sortText: '12_path' })
  if (caps.allowFaker) {
    entries.push({ expr: 'faker.', detailKey: 'tplProvider.ctxFaker', keepOpen: true, sortText: '13_faker' })
  }
  return entries.map((e) => {
    const monaco = wrapExprForMonaco(e.expr, isBareDollar, e.keepOpen)
    return {
      id: `ctx:${e.expr}`,
      label: e.expr,
      insertText: e.expr,
      monacoInsertText: monaco.monacoInsertText,
      monacoIsSnippet: monaco.monacoIsSnippet,
      filterText: isBareDollar ? `$${e.expr}` : e.expr,
      kind: 'context' as const,
      monacoKind: 'Variable' as const,
      detailKey: e.detailKey,
      keepOpen: e.keepOpen,
      retriggerSuggest: e.keepOpen,
      sortText: e.sortText,
    }
  })
}

function buildRequestPropItems(isBareDollar: boolean, isMonaco = false): UnifiedSuggestionItem[] {
  return REQUEST_CONTEXT_PROPS.map((prop) => {
    const fullExpr = `request.${prop.name}`
    const monaco = wrapExprForMonaco(fullExpr, isBareDollar, false)
    return {
      id: `req:${fullExpr}`,
      label: isMonaco ? prop.name : fullExpr,
      insertText: fullExpr,
      monacoInsertText: monaco.monacoInsertText,
      monacoIsSnippet: monaco.monacoIsSnippet,
      // MUST keep `request.` prefix so Monaco never filters out hits when range covers `request.`.
      filterText: isBareDollar ? `$${fullExpr}` : fullExpr,
      kind: 'context' as const,
      monacoKind: 'Field' as const,
      detailKey: prop.detailKey,
      sortText: `0_${prop.name}`,
    }
  })
}

function buildFakerLocaleNamespaceItems(isBareDollar: boolean): UnifiedSuggestionItem[] {
  return FAKER_LOCALE_NAMESPACES.map((entry) => {
    const monaco = wrapExprForMonaco(entry.short, isBareDollar, true)
    return {
      id: `faker-ns:${entry.short}`,
      label: entry.short,
      insertText: entry.short,
      monacoInsertText: monaco.monacoInsertText,
      monacoIsSnippet: monaco.monacoIsSnippet,
      filterText: isBareDollar
        ? `$${[entry.short, entry.full, ...entry.aliases].join(' $')}`
        : [entry.short, entry.full, ...entry.aliases].join(' '),
      kind: 'faker' as const,
      monacoKind: 'Variable' as const,
      detailKey: entry.detailKey,
      keepOpen: true,
      retriggerSuggest: true,
      sortText: `14_${entry.short}`,
    }
  })
}

function filterValidFunctions(functions: VarSuggestFnEntry[]): VarSuggestFnEntry[] {
  return (functions || [])
    .filter((fn) => VALID_FN_NAME_RE.test(fn.name) && !DOC_PLACEHOLDER_RE.test(fn.name))
    .slice()
    .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
}

function buildBuiltinFnItems(
  functions: VarSuggestFnEntry[],
  locale: string | undefined,
  isBareDollar: boolean,
  caps: SceneCapabilities,
): UnifiedSuggestionItem[] {
  return filterValidFunctions(functions)
    .filter((fn) => !fn.name.startsWith('faker.'))
    .filter((fn) => {
      const name = fn.name.trim()
      if (HTTP_FN_NAMES.has(name)) return caps.allowHttpFns
      if (RANDOM_FN_NAMES.has(name)) return caps.allowRandomFns
      return caps.allowDeterministicFns
    })
    .map((fn) => {
      const defaultArgs = resolveDefaultArgs(fn)
      const sig = fnDisplaySignature(fn, locale)
      const displayName = fnDisplayName(fn, locale)
      const call = buildCallParts(fn.name.trim(), fn.signature || sig, defaultArgs, isBareDollar)
      return {
        id: `fn:${fn.name}`,
        label: displayName,
        insertText: call.insertText,
        monacoInsertText: call.monacoInsertText,
        monacoIsSnippet: call.monacoIsSnippet,
        filterText: isBareDollar ? `$${fn.name}` : fn.name,
        kind: 'function' as const,
        monacoKind: 'Function' as const,
        signature: sig,
        detail: localizedDoc(fn, locale),
        hasArgs: fnHasRequiredArgs(fn.signature || sig),
        ...(defaultArgs !== undefined ? { defaultArgs } : {}),
        example: fn.example,
        returns: fn.returns,
        sortText: `20_${fn.name}`,
      }
    })
}

function buildFakerFnItems(
  functions: VarSuggestFnEntry[],
  locale: string | undefined,
  match: FakerNamespaceMatch,
  isBareDollar: boolean,
): UnifiedSuggestionItem[] {
  return filterValidFunctions(functions)
    .filter((fn) => fn.name.startsWith('faker.'))
    .filter((fn) => {
      if (match.cnOnlyAllowed) return true
      const methodName = fn.name.slice('faker.'.length)
      return !(fn.cn_only ?? CN_ONLY_FAKER_FALLBACK.has(methodName))
    })
    .map((fn) => {
      const methodName = fn.name.slice('faker.'.length)
      const canonicalExpr = `${match.prefix}${methodName}`
      const filterExpr = `${match.matchedPrefix}${methodName}`
      const rawSig = fn.signature || `${fn.name}()`
      const methodSig = rawSig.startsWith('faker.') ? rawSig.slice('faker.'.length) : rawSig
      const defaultArgs = resolveDefaultArgs(fn)
      const call = buildCallParts(canonicalExpr, rawSig, defaultArgs, isBareDollar)
      return {
        id: `faker:${canonicalExpr}`,
        label: canonicalExpr,
        insertText: call.insertText,
        monacoInsertText: call.monacoInsertText,
        monacoIsSnippet: call.monacoIsSnippet,
        // Keep user's matchedPrefix (e.g. `faker_jp.name`) so Monaco never filters out alias hits.
        filterText: isBareDollar ? `$${filterExpr}` : filterExpr,
        kind: 'faker' as const,
        monacoKind: 'Function' as const,
        signature: `${match.prefix}${methodSig}`,
        detail: localizedDoc(fn, locale),
        hasArgs: fnHasRequiredArgs(rawSig),
        ...(defaultArgs !== undefined ? { defaultArgs } : {}),
        correctedFromAlias: match.correctedFromAlias,
        example: fn.example ? `\${${canonicalExpr}()}` : undefined,
        returns: fn.returns,
        sortText: `10_${canonicalExpr}`,
      }
    })
}

function trailingEnvMatch(inner: string): { typed: string; token: string } | null {
  const m = /([\p{ID_Start}_][\p{ID_Continue}.]*)$/u.exec(inner)
  if (!m) return null
  const token = m[1]
  const start = m.index
  if (!token.startsWith('env.')) return null
  if (start > 0 && inner[start - 1] === '.') return null
  const typed = token.slice('env.'.length)
  if (typed !== '' && !/^[\p{ID_Continue}]*$/u.test(typed)) return null
  return { typed, token }
}

function trailingVarsMatch(
  inner: string,
  knownSlugs: ReadonlySet<string>,
):
  | { level: 'namespace'; typed: string; token: string }
  | { level: 'members'; setSlug: string; typed: string; token: string }
  | { level: 'unknown_set'; setSlug: string; typed: string; token: string }
  | null {
  const m = /([\p{ID_Start}_][\p{ID_Continue}.]*)$/u.exec(inner)
  if (!m) return null
  const token = m[1]
  const start = m.index
  if (!/^vars(\.|$)/.test(token)) return null
  if (start > 0 && inner[start - 1] === '.') return null
  const rest = token.slice(4)
  if (rest.startsWith('.')) {
    const afterVarsDot = rest.slice(1)
    const dotIdx = afterVarsDot.indexOf('.')
    if (dotIdx >= 0) {
      const setSlug = afterVarsDot.slice(0, dotIdx)
      const typed = afterVarsDot.slice(dotIdx + 1)
      if (!setSlug) return null
      if (typed !== '' && !/^[\p{ID_Continue}]*$/u.test(typed)) return null
      if (knownSlugs.has(setSlug)) {
        return { level: 'members', setSlug, typed, token }
      }
      return { level: 'unknown_set', setSlug, typed, token }
    }
    if (afterVarsDot !== '' && !/^[\p{ID_Continue}]*$/u.test(afterVarsDot)) return null
    return { level: 'namespace', typed: afterVarsDot, token }
  }
  if (rest !== '') return null
  return { level: 'namespace', typed: '', token }
}

/**
 * Unified entry point powering Monaco, `VarInput`, and `VarTextArea` across both Desktop and Server.
 */
export function computeTemplateSuggestions(req: TemplateSuggestRequest): TemplateSuggestResult {
  const before = req.beforeCaret || ''
  const after = req.afterCaret || ''
  const templateEnabled = req.templateSuggest !== false
  const isMonaco = Boolean(req.isMonaco)
  const mode: VarSuggestMode = req.mode ?? 'request'
  const resolvedScene: VarSuggestScene =
    req.scene ?? (mode === 'mock' ? 'mock_body' : 'outbound_request')
  const baseCaps = SCENE_CAPABILITIES[resolvedScene]
  const caps: SceneCapabilities = req.capabilities ? { ...baseCaps, ...req.capabilities } : baseCaps
  const includeFlatVars = Boolean(req.includeFlatVars)
  const envVars = req.envVars ?? []
  const includeEnvCtx = req.includeEnvVars !== false
  const includeEnvVars = req.includeEnvVars ?? envVars.length > 0
  const effectiveVarSets = resolveEffectiveVarSets(req.varSets, req.globalVars)
  const varSetMap = new Map(effectiveVarSets.map((set) => [set.slug, set]))
  const knownSlugs = new Set(varSetMap.keys())
  const maxResults = req.maxResults ?? (isMonaco ? 0 : DEFAULT_MAX_SUGGESTIONS)

  // 1) JSON directive key position (`"$` or `"$i`, NOT `"${`) -> ONLY legal directives.
  if (templateEnabled && isMonaco && caps.allowDirectives && isJsonDirectiveKeyPos(before, after)) {
    const m = /"\$([\p{ID_Start}_]*)$/u.exec(before)
    const typed = m?.[1] ?? ''
    return {
      trigger: 'directive_key',
      fragment: typed,
      replaceLen: 1 + typed.length,
      items: buildDirectiveKeyItems(typed),
    }
  }

  // 2) `${...` braced or bare `$...` template expression.
  if (templateEnabled) {
    const braced = BRACED_FRAGMENT_RE.exec(before)
    const bare = braced ? null : BARE_DOLLAR_FRAGMENT_RE.exec(before)
    if (braced || bare) {
      const isBareDollar = Boolean(bare)
      const fragment = (braced ? braced[1] : bare![2]) ?? ''
      const query = fragment.trim()
      const lower = query.toLowerCase()
      const replaceLen = braced ? fragment.length : 1 + fragment.length

      // 2a) `request.*`
      if (lower.startsWith('request.')) {
        if (!caps.allowRequestCtx) {
          return { trigger: isBareDollar ? 'bare' : 'braced', fragment, replaceLen, items: [] }
        }
        const suffix = lower.slice('request.'.length)
        const items = rankAndSlice(
          buildRequestPropItems(isBareDollar, isMonaco),
          suffix,
          (it) => [it.insertText.slice('request.'.length), it.insertText],
          maxResults,
        )
        return { trigger: isBareDollar ? 'bare' : 'braced', fragment, replaceLen, items }
      }

      // 2b) `faker.*` / `faker_<locale>.*` / alias (e.g. `faker_jp.*` -> `faker_ja.*`)
      const fakerMatch = matchFakerNamespacePrefix(lower)
      if (fakerMatch) {
        if (!caps.allowFaker) {
          return { trigger: isBareDollar ? 'bare' : 'braced', fragment, replaceLen, items: [] }
        }
        const items = rankAndSlice(
          buildFakerFnItems(req.functions, req.locale, fakerMatch, isBareDollar),
          fakerMatch.suffix,
          (it) => [it.label.slice(fakerMatch.prefix.length), it.label, it.filterText],
          maxResults,
        )
        if (
          items.length === 0 &&
          isMonaco &&
          !isBareDollar &&
          fakerMatch.prefix === 'faker.' &&
          fakerMatch.suffix === ''
        ) {
          items.push({
            id: 'ctx:faker',
            label: 'faker',
            insertText: 'faker',
            monacoInsertText: 'faker',
            monacoIsSnippet: false,
            filterText: 'faker.',
            kind: 'context',
            monacoKind: 'Variable',
            detailKey: 'tplProvider.ctxFaker',
            sortText: '99_faker',
          })
        }
        return { trigger: isBareDollar ? 'bare' : 'braced', fragment, replaceLen, items }
      }

      // 2c) `env.*` (isolated top-level runtime environment variables)
      const envMatch = trailingEnvMatch(fragment)
      if (envMatch) {
        if (!includeEnvVars) {
          return {
            trigger: isBareDollar ? 'bare' : 'braced',
            fragment,
            replaceLen,
            isEnvMemberLevel: true,
            items: [],
          }
        }
        const items = rankAndSlice(
          buildEnvItems(envVars, isBareDollar, isMonaco && !isBareDollar),
          envMatch.typed.toLowerCase(),
          (it) => [it.insertText.slice('env.'.length), it.insertText],
          maxResults,
        )
        return {
          trigger: isBareDollar ? 'bare' : 'braced',
          fragment,
          replaceLen,
          isEnvMemberLevel: true,
          items,
        }
      }

      // 2d) `vars.*` (dynamic named variable set namespaces + strict member scoping)
      const varsMatch = trailingVarsMatch(fragment, knownSlugs)
      if (varsMatch) {
        if (varsMatch.level === 'unknown_set') {
          const isMonacoBracedMember = isMonaco && !isBareDollar
          return {
            trigger: isBareDollar ? 'bare' : 'braced',
            fragment,
            replaceLen: isMonacoBracedMember ? varsMatch.typed.length : replaceLen,
            isVarsMemberLevel: true,
            items: [],
          }
        }

        if (varsMatch.level === 'members') {
          const isMonacoBracedMember = isMonaco && !isBareDollar
          const targetSet = varSetMap.get(varsMatch.setSlug)!
          const memberItems = buildSetVarItems(targetSet, isBareDollar, isMonacoBracedMember)
          const typedLower = varsMatch.typed.toLowerCase()
          const filteredMembers =
            isMonacoBracedMember && typedLower
              ? memberItems.filter((it) => it.label.toLowerCase().startsWith(typedLower))
              : memberItems
          const items = rankAndSlice(
            filteredMembers,
            typedLower,
            (it) =>
              isMonacoBracedMember
                ? [it.label]
                : [it.label.slice(`vars.${targetSet.slug}.`.length), it.label],
            maxResults,
          )
          return {
            trigger: isBareDollar ? 'bare' : 'braced',
            fragment,
            replaceLen: isMonacoBracedMember ? varsMatch.typed.length : replaceLen,
            isVarsMemberLevel: true,
            items,
          }
        }

        const isMonacoBracedNs = isMonaco && !isBareDollar
        const suffix = lower.startsWith('vars.') ? lower.slice('vars.'.length) : ''
        const serverMonacoNsOnly = isMonacoBracedNs && !includeEnvVars && !includeFlatVars
        const nsItems = buildVarsSetNamespaceItems(
          effectiveVarSets,
          isBareDollar,
          serverMonacoNsOnly,
          varsMatch.token === 'vars',
        )
        const setVarItems = includeFlatVars
          ? effectiveVarSets.flatMap((set) => buildSetVarItems(set, isBareDollar))
          : []
        const ordered = serverMonacoNsOnly
          ? nsItems
          : [
              ...(varsMatch.token === 'vars'
                ? buildRootContextItems(isBareDollar, caps, includeEnvCtx).filter((i) => i.id === 'ctx:vars.')
                : []),
              ...nsItems,
              ...setVarItems,
            ]

        const items = rankAndSlice(
          ordered,
          serverMonacoNsOnly ? '' : suffix,
          (it) => [it.label.startsWith('vars.') ? it.label.slice('vars.'.length) : it.label, it.label],
          maxResults,
        )
        return {
          trigger: isBareDollar ? 'bare' : 'braced',
          fragment,
          replaceLen: serverMonacoNsOnly ? varsMatch.typed.length : replaceLen,
          items,
        }
      }

      // 2e) Root-level `${...}` or `$...`
      const envItems = includeEnvVars ? buildEnvItems(envVars, isBareDollar) : []
      const setVarItems = effectiveVarSets.flatMap((set) => buildSetVarItems(set, isBareDollar))
      const nsSubItems = buildVarsSetNamespaceItems(effectiveVarSets, isBareDollar, false, false)
      const ctxItems = buildRootContextItems(isBareDollar, caps, includeEnvCtx)
      const fnItems = buildBuiltinFnItems(req.functions, req.locale, isBareDollar, caps)
      const fakerLocaleItems =
        caps.allowFaker && (isMonaco || lower.length > 0) ? buildFakerLocaleNamespaceItems(isBareDollar) : []

      const ordered = includeFlatVars
        ? mode === 'mock'
          ? [...setVarItems, ...envItems, ...ctxItems, ...nsSubItems, ...fakerLocaleItems, ...fnItems]
          : [...envItems, ...setVarItems, ...ctxItems, ...nsSubItems, ...fakerLocaleItems, ...fnItems]
        : mode === 'mock'
          ? [...ctxItems, ...setVarItems, ...envItems, ...nsSubItems, ...fakerLocaleItems, ...fnItems]
          : [...ctxItems, ...envItems, ...setVarItems, ...nsSubItems, ...fakerLocaleItems, ...fnItems]

      const items = rankAndSlice(
        ordered,
        lower,
        (it) => [it.label, it.insertText, it.filterText],
        maxResults,
      )
      return { trigger: isBareDollar ? 'bare' : 'braced', fragment, replaceLen, items }
    }
  }

  // 3) Static presets (common HTTP headers / content types / Redis commands / API keys).
  if (
    req.allowStatic &&
    req.staticSuggestions &&
    req.staticSuggestions.length > 0 &&
    (!templateEnabled || !before.includes('${'))
  ) {
    const items = buildStaticItems(before, req.staticSuggestions, maxResults)
    return { trigger: 'static', fragment: before, replaceLen: before.length, items }
  }

  return { trigger: 'none', fragment: '', replaceLen: 0, items: [] }
}

function findTemplateReplaceEnd(src: string, openIdx: number, tailStart: number): number {
  if (src[tailStart] === '}') return tailStart + 1
  let inQuote: '"' | "'" | null = null
  let escaped = false
  let braceDepth = 0
  for (let i = openIdx + 2; i < tailStart && i < src.length; i += 1) {
    const ch = src[i]
    if (inQuote !== null) {
      if (escaped) {
        escaped = false
      } else if (ch === '\\') {
        escaped = true
      } else if (ch === inQuote) {
        inQuote = null
      }
      continue
    }
    if (ch === '"' || ch === "'") {
      inQuote = ch
    } else if (ch === '{') {
      braceDepth += 1
    } else if (ch === '}' && braceDepth > 0) {
      braceDepth -= 1
    }
  }

  for (let j = tailStart; j < src.length; j += 1) {
    const ch = src[j]
    if (ch === '\n' || ch === '\r') break
    if (inQuote !== null) {
      if (escaped) {
        escaped = false
      } else if (ch === '\\') {
        escaped = true
      } else if (ch === inQuote) {
        inQuote = null
      }
      continue
    }
    if (ch === '"' || ch === "'") {
      inQuote = ch
      continue
    }
    if (ch === '$' && src[j + 1] === '{') break
    if (ch === '{') {
      braceDepth += 1
      continue
    }
    if (ch === '}') {
      if (braceDepth > 0) {
        braceDepth -= 1
        continue
      }
      return j + 1
    }
  }
  return tailStart
}

/**
 * Applies a selected template suggestion to plain input / textarea text.
 */
export function applyTemplateSuggestion(
  text: string,
  caret: number,
  item: Pick<UnifiedSuggestionItem, 'insertText' | 'hasArgs' | 'defaultArgs' | 'keepOpen'> | string,
  selectionEnd?: number,
): { text: string; caret: number; selectEnd?: number; reopenSuggest: boolean } {
  const src = text || ''
  const at = Math.max(0, Math.min(Number.isFinite(caret) ? caret : src.length, src.length))
  const rawEnd = selectionEnd === undefined || !Number.isFinite(selectionEnd) ? at : selectionEnd
  const selEnd = Math.max(at, Math.min(rawEnd, src.length))
  const before = src.slice(0, at)

  const insertText = typeof item === 'string' ? item : item.insertText
  const hasArgs = typeof item === 'string' ? false : Boolean(item.hasArgs)
  const defaultArgs = typeof item === 'string' ? undefined : item.defaultArgs
  const keepOpen = typeof item === 'string' ? insertText.endsWith('.') : Boolean(item.keepOpen)
  const inserted = `\${${insertText}}`

  const braced = BRACED_FRAGMENT_RE.exec(before)
  const bare = braced ? null : BARE_DOLLAR_FRAGMENT_RE.exec(before)
  const start = braced ? braced.index : bare ? bare.index + bare[1].length : at
  const replaceEnd = braced ? findTemplateReplaceEnd(src, start, selEnd) : selEnd
  const nextText = src.slice(0, start) + inserted + src.slice(replaceEnd)

  if (keepOpen) {
    return {
      text: nextText,
      caret: start + 2 + insertText.length,
      reopenSuggest: true,
    }
  }

  if (defaultArgs && insertText.endsWith(`(${defaultArgs})`)) {
    const argStart = start + 2 + insertText.length - defaultArgs.length - 1
    const argEnd = argStart + defaultArgs.length
    return {
      text: nextText,
      caret: argStart,
      selectEnd: argEnd,
      reopenSuggest: false,
    }
  }

  if (hasArgs && insertText.endsWith('()')) {
    return {
      text: nextText,
      caret: start + 2 + insertText.length - 1,
      reopenSuggest: false,
    }
  }

  return {
    text: nextText,
    caret: start + inserted.length,
    reopenSuggest: false,
  }
}

export function scanVarSpans(text: string): VarSpan[] {
  const src = text || ''
  const spans: VarSpan[] = []
  let i = 0
  while (i < src.length) {
    const open = src.indexOf('${', i)
    if (open < 0) break
    if (open > 0 && src[open - 1] === '$') {
      i = open + 2
      continue
    }
    const innerStart = open + 2
    const close = src.indexOf('}', innerStart)
    if (close < 0) {
      spans.push({
        open,
        innerStart,
        innerEnd: src.length,
        end: src.length,
        inner: src.slice(innerStart),
        closed: false,
      })
      break
    }
    spans.push({
      open,
      innerStart,
      innerEnd: close,
      end: close + 1,
      inner: src.slice(innerStart, close),
      closed: true,
    })
    i = close + 1
  }
  return spans
}

export function findVarSpanAtOffset(text: string, offset: number): VarSpan | null {
  const spans = scanVarSpans(text)
  return spans.find((span) => offset >= span.open && offset <= span.end) ?? null
}

export function resolveVarPreview(
  inner: string,
  ctx: {
    envVars?: VarSuggestEnvEntry[]
    globalVars?: VarSuggestBankEntry[]
    varSets: VarSuggestSetEntry[]
    functions: VarSuggestFnEntry[]
    locale?: string
  },
): ResolvedVarPreview {
  const expr = (inner || '').trim()
  if (!expr) return { expr, kind: 'unknown' }

  if (expr.startsWith('env.')) {
    const key = expr.slice('env.'.length)
    if (!key || key.includes('.')) return { expr, kind: 'unknown' }
    const envHit = (ctx.envVars ?? []).find((v) => v.key === key)
    if (!envHit) return { expr, kind: 'unknown' }
    return {
      expr,
      kind: 'env',
      sourceLabel: envHit.envName,
      isSecret: Boolean(envHit.isSecret),
      value: envHit.isSecret ? null : (envHit.valuePreview ?? null),
      detail: envHit.isSecret ? undefined : (envHit.description ?? undefined),
    }
  }

  if (expr.startsWith('vars.')) {
    const rest = expr.slice('vars.'.length)
    const dotIdx = rest.indexOf('.')
    if (dotIdx <= 0) return { expr, kind: 'unknown' }
    const setSlug = rest.slice(0, dotIdx)
    const varName = rest.slice(dotIdx + 1)
    if (!varName || varName.includes('.')) return { expr, kind: 'unknown' }
    const effectiveSets = resolveEffectiveVarSets(ctx.varSets, ctx.globalVars)
    const set = effectiveSets.find((entry) => entry.slug === setSlug)
    if (!set) return { expr, kind: 'unknown' }
    const hit = set.variables.find((v) => v.name === varName)
    if (!hit) return { expr, kind: 'unknown' }
    return {
      expr,
      kind: set.slug === 'global' ? 'global' : 'var_set',
      sourceLabel: set.name,
      isSecret: Boolean(hit.isSecret),
      value: hit.isSecret ? null : (hit.valuePreview ?? null),
      detail: hit.isSecret ? undefined : (hit.description ?? undefined),
    }
  }

  if (expr === 'path' || expr.startsWith('path.') || expr === 'request' || expr.startsWith('request.')) {
    return { expr, kind: 'context' }
  }

  const fnName = /^[A-Za-z_][\w.]*/.exec(expr)?.[0] ?? ''
  if (fnName) {
    const fnHit = ctx.functions.find((f) => f.name === fnName)
    if (fnHit) {
      return {
        expr,
        kind: fnName.startsWith('faker.') ? 'faker' : 'function',
        detail: localizedDoc(fnHit, ctx.locale),
      }
    }
    const fakerMatch = matchFakerNamespacePrefix(fnName)
    if (fakerMatch) {
      const canonical = `faker.${fnName.slice(fakerMatch.matchedPrefix.length)}`
      const canonicalHit = ctx.functions.find((f) => f.name === canonical)
      if (canonicalHit) {
        return {
          expr,
          kind: 'faker',
          detail: localizedDoc(canonicalHit, ctx.locale),
        }
      }
    }
  }

  return { expr, kind: 'unknown' }
}
