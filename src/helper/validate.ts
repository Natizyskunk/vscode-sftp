/**
 * A minimal schema validator for sftp.json, replacing joi (which was the largest part of
 * the bundle and took ~35 ms to load).
 *
 * It mirrors how the config was validated with joi (`convert: false`, `allowUnknown: true`,
 * stop at the first error): types are checked strictly, unknown keys are allowed at any
 * depth, `undefined` means "not set", and the message has joi's form, e.g.
 * `"port" must be an integer` or `"ignore[1]" must be a string`.
 */

/** Returns an error message, or undefined when `value` is valid. */
export interface Check {
  (value: any, path: string): string | undefined;
  /** The JSON type this check accepts, used to pick the message for alternatives. */
  type?: string;
  required?: boolean;
}

const fail = (path: string, message: string) => `"${path || 'value'}" ${message}`;

/** The message for a value of the wrong type, per type. */
const WRONG_TYPE = {
  string: 'must be a string',
  number: 'must be a number',
  boolean: 'must be a boolean',
  array: 'must be an array',
  object: 'must be of type object',
};

function make(type: string, check: (value: any, path: string) => string | undefined, allow: any[]): Check {
  const fn: Check = (value, path) => (allow.includes(value) ? undefined : check(value, path));
  fn.type = type;
  return fn;
}

function typeOf(value: any): string {
  if (Array.isArray(value)) return 'array';
  if (value === null) return 'null';
  return typeof value;
}

/** A non-empty string, or one of `allow`. */
export const string = (...allow: any[]): Check =>
  make(
    'string',
    (value, path) => {
      if (typeof value !== 'string') return fail(path, WRONG_TYPE.string);
      if (value === '') return fail(path, 'is not allowed to be empty');
      return undefined;
    },
    allow
  );

/** `true` or `false`, or one of `allow`. */
export const boolean = (...allow: any[]): Check =>
  make('boolean', (value, path) => (typeof value === 'boolean' ? undefined : fail(path, WRONG_TYPE.boolean)), allow);

/**
 * A finite number. Unless `unsafe`, it must be within ±(2^53 - 1), as joi requires by
 * default.
 */
export const number = ({ integer = false, unsafe = false } = {}): Check =>
  make(
    'number',
    (value, path) => {
      if (typeof value !== 'number' || Number.isNaN(value)) return fail(path, WRONG_TYPE.number);
      if (!Number.isFinite(value)) return fail(path, 'cannot be infinity');
      if (!unsafe && Math.abs(value) > Number.MAX_SAFE_INTEGER) return fail(path, 'must be a safe number');
      if (integer && !Number.isInteger(value)) return fail(path, 'must be an integer');
      return undefined;
    },
    []
  );

/** Anything. */
export const any = (): Check => make('any', () => undefined, []);

/** Exactly one of `values`. */
export const oneOf = (...values: any[]): Check =>
  make(
    'any',
    (value, path) => fail(path, `must be one of [${values.map(v => (v === null ? 'null' : String(v))).join(', ')}]`),
    values
  );

/** An array whose items all pass `item`. */
export const array = (item: Check): Check =>
  make(
    'array',
    (value, path) => {
      if (!Array.isArray(value)) return fail(path, WRONG_TYPE.array);
      for (let i = 0; i < value.length; i++) {
        const error = item(value[i], `${path}[${i}]`);
        if (error) return error;
      }
      return undefined;
    },
    []
  );

/** A plain object (or one of `allow`). Keys in `shape` are checked in order; others are allowed. */
export const object = (shape: { [key: string]: Check } = {}, ...allow: any[]): Check =>
  make(
    'object',
    (value, path) => {
      if (typeOf(value) !== 'object') return fail(path, WRONG_TYPE.object);
      for (const key of Object.keys(shape)) {
        const check = shape[key];
        const keyPath = path ? `${path}.${key}` : key;
        const v = value[key];
        if (v === undefined) {
          if (check.required) return fail(keyPath, 'is required');
          continue;
        }
        const error = check(v, keyPath);
        if (error) return error;
      }
      return undefined;
    },
    allow
  );

/**
 * Passes when any of `checks` passes. Otherwise the error of the check for the value's type
 * is reported, or a list of the accepted types when no check is for that type.
 */
export const alternatives = (...checks: Check[]): Check =>
  make(
    'alternatives',
    (value, path) => {
      const errors = checks.map(check => check(value, path));
      if (errors.some(error => error === undefined)) return undefined;
      // Like joi: when the value has the right type for one of the checks, its specific
      // error (e.g. "must be an integer", or a bad array item) says more than the list.
      const type = typeOf(value);
      const sameType = checks.findIndex(check => check.type === type);
      if (sameType !== -1 && errors[sameType] !== fail(path, WRONG_TYPE[type])) return errors[sameType];
      return fail(path, `must be one of [${checks.map(check => check.type).join(', ')}]`);
    },
    []
  );

/** Marks a key of an `object` shape as required. */
export function required(check: Check): Check {
  const fn: Check = (value, path) => check(value, path);
  fn.type = check.type;
  fn.required = true;
  return fn;
}

/** Validates `value` against `check`; returns `{ message }` on failure, like joi did. */
export function validate(value: any, check: Check): { message: string } | undefined {
  const message = check(value, '');
  return message === undefined ? undefined : { message };
}
