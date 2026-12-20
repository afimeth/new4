import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { isDeepStrictEqual } from 'node:util';

export const schema = JSON.parse(readFileSync(new URL('./schema.json', import.meta.url), 'utf8'));

const schemaMaps = ['$defs', 'properties'];
const schemaArrays = ['allOf', 'anyOf', 'oneOf'];
const schemaChildren = ['items', 'contains', 'if', 'then', 'else'];
const supported = new Set([
  ...schemaMaps, ...schemaArrays, ...schemaChildren,
  '$schema', '$ref', '$comment', 'title', 'description',
  'type', 'const', 'enum', 'format', 'pattern', 'minLength', 'maxLength',
  'minimum', 'maximum', 'required', 'additionalProperties', 'minItems', 'maxItems', 'uniqueItems',
]);

const isObject = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const typeChecks = {
  array: Array.isArray,
  boolean: (value) => typeof value === 'boolean',
  integer: Number.isInteger,
  null: (value) => value === null,
  object: isObject,
  string: (value) => typeof value === 'string',
};

function resolveRef(reference) {
  const match = /^#\/\$defs\/([A-Za-z][A-Za-z0-9]*)$/.exec(reference);
  assert.ok(match && Object.hasOwn(schema.$defs, match[1]), `Unresolved reference ${reference}`);
  return schema.$defs[match[1]];
}

export function assertSupported(rule) {
  assert.ok(isObject(rule));
  for (const keyword of Object.keys(rule)) {
    assert.ok(supported.has(keyword), `Unsupported schema keyword ${keyword}`);
  }
  if ('$ref' in rule) resolveRef(rule.$ref);
  if ('type' in rule) assert.ok(Object.hasOwn(typeChecks, rule.type));
  if ('format' in rule) assert.equal(rule.format, 'date-time');
  if ('additionalProperties' in rule) assert.equal(rule.additionalProperties, false);
  for (const keyword of schemaMaps) Object.values(rule[keyword] ?? {}).forEach(assertSupported);
  for (const keyword of schemaArrays) (rule[keyword] ?? []).forEach(assertSupported);
  for (const keyword of schemaChildren) {
    if (keyword in rule) assertSupported(rule[keyword]);
  }
}

function isUtcTimestamp(value) {
  const date = new Date(value);
  const canonical = value.includes('.') ? value : value.replace(/Z$/, '.000Z');
  return Number.isFinite(date.getTime()) && date.toISOString() === canonical;
}

export function matches(rule, value) {
  const check = (part) => matches(part, value);

  if (rule.$ref && !check(resolveRef(rule.$ref))) return false;
  if (rule.type && !typeChecks[rule.type](value)) return false;
  if ('const' in rule && !isDeepStrictEqual(rule.const, value)) return false;
  if (rule.enum && !rule.enum.some((item) => isDeepStrictEqual(item, value))) return false;
  if (rule.allOf && !rule.allOf.every(check)) return false;
  if (rule.anyOf && !rule.anyOf.some(check)) return false;
  if (rule.oneOf && rule.oneOf.filter(check).length !== 1) return false;
  if (rule.if && !check(check(rule.if) ? (rule.then ?? {}) : (rule.else ?? {}))) return false;

  if (typeof value === 'string') {
    const { minLength = 0, maxLength = Infinity } = rule;
    const length = [...value].length;
    return length >= minLength && length <= maxLength
      && (!rule.pattern || new RegExp(rule.pattern, 'u').test(value))
      && (!rule.format || isUtcTimestamp(value));
  }

  if (typeof value === 'number') {
    const { minimum = -Infinity, maximum = Infinity } = rule;
    return Number.isFinite(value) && value >= minimum && value <= maximum;
  }

  if (Array.isArray(value)) {
    const { minItems = 0, maxItems = Infinity } = rule;
    return value.length >= minItems && value.length <= maxItems
      && (!rule.uniqueItems || value.every((item, index) =>
        value.findIndex((candidate) => isDeepStrictEqual(candidate, item)) === index))
      && (!rule.items || value.every((item) => matches(rule.items, item)))
      && (!rule.contains || value.some((item) => matches(rule.contains, item)));
  }

  if (isObject(value)) {
    const properties = rule.properties ?? {};
    return (rule.required ?? []).every((key) => Object.hasOwn(value, key))
      && Object.entries(value).every(([key, item]) => Object.hasOwn(properties, key)
        ? matches(properties[key], item)
        : rule.additionalProperties !== false);
  }

  return true;
}
