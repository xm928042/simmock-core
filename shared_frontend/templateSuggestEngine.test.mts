import assert from 'node:assert/strict'
import fs from 'node:fs'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  RESERVED_VAR_SET_SLUGS,
  computeTemplateSuggestions,
  resolveVarPreview,
  type TemplateSuggestRequest,
} from './templateSuggestEngine.ts'

const ENGINE_PATH = fileURLToPath(new URL('./templateSuggestEngine.ts', import.meta.url))

function makeBase(): Omit<TemplateSuggestRequest, 'beforeCaret'> {
  return {
    envVars: [
      { key: 'BASE_URL', envName: 'dev', valuePreview: 'https://dev.local', isSecret: false },
      { key: 'API_KEY', envName: 'dev', valuePreview: 'should-mask', isSecret: true },
    ],
    varSets: [
      {
        slug: 'global',
        name: 'Global',
        isBuiltin: true,
        variables: [{ name: 'tenant_id', valuePreview: 't1', isSecret: false }],
      },
      {
        slug: 'test',
        name: 'Test Set',
        variables: [
          { name: 'token', valuePreview: 'tok1', isSecret: false },
          { name: 'secret_tok', valuePreview: 's1', isSecret: true },
        ],
      },
      {
        slug: 'uat',
        name: 'UAT Set',
        variables: [{ name: 'uat_only', valuePreview: 'u1', isSecret: false }],
      },
      {
        slug: 'interface',
        name: 'Forbidden',
        variables: [{ name: 'leak', valuePreview: 'x', isSecret: false }],
      },
      {
        slug: 'env',
        name: 'ForbiddenEnv',
        variables: [{ name: 'leak_env', valuePreview: 'x', isSecret: false }],
      },
      {
        slug: 'UPPER',
        name: 'BadCase',
        variables: [{ name: 'bad', valuePreview: 'x', isSecret: false }],
      },
    ],
    functions: [],
  }
}

test('source invariants: zero interface remnants, CJK, runtime imports, or require()', () => {
  const src = fs.readFileSync(ENGINE_PATH, 'utf8')
  assert.equal(src.includes('interfaceVars'), false, 'source must not contain interfaceVars')
  assert.equal(src.includes('vars.interface'), false, 'source must not contain vars.interface')
  const withoutReservedSet = src.replace(/RESERVED_VAR_SET_SLUGS[\s\S]*?\]\)/, '')
  assert.equal(
    /['"]interface['"]/.test(withoutReservedSet),
    false,
    'source must not contain non-reserved interface literal',
  )
  assert.equal(
    /[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]/.test(src),
    false,
    'source must contain zero CJK characters',
  )
  assert.equal(/^\s*import\s+(?!type\b)/m.test(src), false, 'source must have zero runtime imports')
  assert.equal(/\brequire\s*\(/.test(src), false, 'source must have zero require() calls')
})

test('RESERVED_VAR_SET_SLUGS matches all 8 reserved slugs', () => {
  assert.deepEqual(
    [...RESERVED_VAR_SET_SLUGS].sort(),
    ['api', 'auth', 'env', 'interface', 'mock', 'req', 'request', 'scenario'],
  )
})

test('env. 2-level completion supports secret masking, Monaco filterText, and opt-out', () => {
  const base = makeBase()
  const envRes = computeTemplateSuggestions({ ...base, beforeCaret: '${env.' })
  assert.deepEqual(
    envRes.items.map((i) => i.insertText).sort(),
    ['env.API_KEY', 'env.BASE_URL'],
  )
  const secretItem = envRes.items.find((i) => i.insertText === 'env.API_KEY')
  assert.equal(secretItem?.isSecret, true)
  assert.equal(secretItem?.detailKey, 'varInput.secretMasked')
  assert.equal(secretItem?.detail, 'dev')
  assert.equal(envRes.items.find((i) => i.insertText === 'env.BASE_URL')?.isSecret, false)
  assert.equal(envRes.isEnvMemberLevel, true)
  assert.ok(envRes.items.every((i) => i.filterText.startsWith('env.')))

  const before = '${env.AP'
  const envMonaco = computeTemplateSuggestions({ ...base, beforeCaret: before, isMonaco: true })
  assert.deepEqual(
    envMonaco.items.map((i) => i.insertText),
    ['env.API_KEY'],
  )
  assert.equal(envMonaco.items[0].label, 'API_KEY')
  assert.ok(envMonaco.items[0].filterText.startsWith('env.AP'))
  assert.equal(
    envMonaco.items[0].filterText.startsWith(before.slice(before.length - envMonaco.replaceLen)),
    true,
  )

  const envDisabled = computeTemplateSuggestions({
    ...base,
    includeEnvVars: false,
    beforeCaret: '${env.',
  })
  assert.deepEqual(envDisabled.items, [])
  const rootNoEnv = computeTemplateSuggestions({
    ...base,
    includeEnvVars: false,
    beforeCaret: '${',
  })
  assert.equal(
    rootNoEnv.items.some((i) => i.id === 'ctx:env.' || i.kind === 'env'),
    false,
  )
})

test('vars. lists valid configured sets across default, server Monaco, and desktop Monaco modes', () => {
  const base = makeBase()
  const varsRes = computeTemplateSuggestions({ ...base, beforeCaret: '${vars.' })
  assert.deepEqual(
    varsRes.items.map((i) => i.insertText),
    ['vars.global.', 'vars.test.', 'vars.uat.'],
  )
  assert.ok(varsRes.items.every((i) => i.filterText.startsWith('vars.')))
  assert.equal(
    varsRes.items.some((i) => i.insertText.includes('interface') || i.insertText.includes('env') || i.insertText.includes('UPPER')),
    false,
  )

  const serverMonaco = computeTemplateSuggestions({
    ...base,
    includeEnvVars: false,
    includeFlatVars: false,
    isMonaco: true,
    beforeCaret: '${vars.',
  })
  assert.deepEqual(
    serverMonaco.items.map((i) => i.label),
    ['global', 'test', 'uat'],
  )
  assert.equal(serverMonaco.replaceLen, 0)
  assert.ok(serverMonaco.items.every((i) => i.filterText === i.label))

  const desktopMonaco = computeTemplateSuggestions({
    ...base,
    includeEnvVars: true,
    includeFlatVars: true,
    isMonaco: true,
    beforeCaret: '${vars.',
  })
  assert.deepEqual(
    desktopMonaco.items.slice(0, 3).map((i) => i.insertText),
    ['vars.global.', 'vars.test.', 'vars.uat.'],
  )
  assert.ok(desktopMonaco.items.every((i) => i.filterText.startsWith('vars.')))
  assert.equal(
    desktopMonaco.items.some((i) => i.kind === 'env'),
    false,
  )

  const fallbackRes = computeTemplateSuggestions({
    varSets: [{ slug: 'test', name: 'Test', variables: [{ name: 'a' }] }],
    globalVars: [{ name: 'g1' }],
    functions: [],
    beforeCaret: '${vars.',
  })
  assert.deepEqual(
    fallbackRes.items.map((i) => i.insertText),
    ['vars.global.', 'vars.test.'],
  )
})

test('vars.test. scopes strictly to test set with secret masking and Monaco filterText', () => {
  const base = makeBase()
  const testRes = computeTemplateSuggestions({
    ...base,
    includeFlatVars: true,
    beforeCaret: '${vars.test.',
  })
  assert.deepEqual(
    testRes.items.map((i) => i.insertText).sort(),
    ['vars.test.secret_tok', 'vars.test.token'],
  )
  const secretItem = testRes.items.find((i) => i.insertText === 'vars.test.secret_tok')
  assert.equal(secretItem?.isSecret, true)
  assert.equal(secretItem?.detail, undefined)
  assert.equal(secretItem?.detailKey, 'varInput.secretMasked')
  assert.ok(testRes.items.every((i) => i.filterText.startsWith('vars.test.')))
  assert.ok(testRes.items.every((i) => i.kind === 'var_set'))

  const before = '${vars.test.to'
  const testMonaco = computeTemplateSuggestions({ ...base, beforeCaret: before, isMonaco: true })
  assert.deepEqual(
    testMonaco.items.map((i) => i.insertText),
    ['token'],
  )
  assert.equal(testMonaco.replaceLen, 2)
  assert.equal(
    testMonaco.items[0].filterText.startsWith(before.slice(before.length - testMonaco.replaceLen)),
    true,
  )

  const globalRes = computeTemplateSuggestions({ ...base, beforeCaret: '${vars.global.' })
  assert.deepEqual(
    globalRes.items.map((i) => i.insertText),
    ['vars.global.tenant_id'],
  )
  assert.equal(globalRes.items[0].kind, 'global')
})

test('bare dollar prefixes preserve $-prefixed filterText and unknown/removed sets return empty', () => {
  const base = makeBase()
  const bareEnv = computeTemplateSuggestions({ ...base, beforeCaret: '$env.' })
  assert.ok(bareEnv.items.length > 0 && bareEnv.items.every((i) => i.filterText.startsWith('$env.')))
  const bareVars = computeTemplateSuggestions({ ...base, beforeCaret: '$vars.' })
  assert.ok(bareVars.items.length > 0 && bareVars.items.every((i) => i.filterText.startsWith('$vars.')))
  const bareTest = computeTemplateSuggestions({ ...base, beforeCaret: '$vars.test.' })
  assert.ok(bareTest.items.length > 0 && bareTest.items.every((i) => i.filterText.startsWith('$vars.test.')))

  assert.deepEqual(computeTemplateSuggestions({ ...base, beforeCaret: '${vars.interface.' }).items, [])
  assert.deepEqual(computeTemplateSuggestions({ ...base, beforeCaret: '${vars.missing.' }).items, [])
})

test('root completion emits env. and vars.<set>.<var> without flat vars.API_KEY or interface', () => {
  const base = makeBase()
  const rootRes = computeTemplateSuggestions({ ...base, beforeCaret: '${', includeFlatVars: true })
  assert.equal(rootRes.items.some((i) => i.id === 'ctx:env.'), true)
  assert.equal(rootRes.items.some((i) => i.id === 'ctx:vars.'), true)
  assert.equal(rootRes.items.some((i) => i.insertText === 'env.API_KEY'), true)
  assert.equal(rootRes.items.some((i) => i.insertText === 'vars.test.token'), true)
  assert.equal(rootRes.items.some((i) => i.insertText === 'vars.API_KEY'), false)
  assert.equal(rootRes.items.some((i) => i.insertText.includes('interface')), false)
})

test('resolveVarPreview resolves env, global, and var_set with masking and rejects removed/flat forms', () => {
  const base = makeBase()
  const envSecret = resolveVarPreview('env.API_KEY', base)
  assert.equal(envSecret.kind, 'env')
  assert.equal(envSecret.isSecret, true)
  assert.equal(envSecret.value, null)

  assert.equal(resolveVarPreview('env.BASE_URL', base).value, 'https://dev.local')
  assert.equal(resolveVarPreview('vars.global.tenant_id', base).kind, 'global')

  const testTok = resolveVarPreview('vars.test.token', base)
  assert.equal(testTok.kind, 'var_set')
  assert.equal(testTok.sourceLabel, 'Test Set')
  assert.equal(resolveVarPreview('vars.test.secret_tok', base).value, null)

  assert.equal(resolveVarPreview('vars.interface.leak', base).kind, 'unknown')
  assert.equal(resolveVarPreview('vars.API_KEY', base).kind, 'unknown')
})
