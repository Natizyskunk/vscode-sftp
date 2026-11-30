// Replacements for lru-cache, lodash.debounce and tmp.
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import LRUCache from '../lruCache';
import { debounce } from '../debounce';
import { makeTmpFile } from '../file';

describe('LRUCache', () => {
  test('keeps at most `max` entries and drops the least recently used', () => {
    const cache = new LRUCache<string, number>({ max: 2 });
    cache.set('a', 1).set('b', 2);
    expect(cache.get('a')).toBe(1); // a is now more recent than b
    cache.set('c', 3);
    expect(cache.has('b')).toBe(false);
    expect(cache.get('a')).toBe(1);
    expect(cache.get('c')).toBe(3);
    expect(cache.size).toBe(2);
  });

  test('setting an existing key updates it without evicting another', () => {
    const cache = new LRUCache<string, number>({ max: 2 });
    cache.set('a', 1).set('b', 2).set('a', 10);
    expect(cache.get('a')).toBe(10);
    expect(cache.get('b')).toBe(2);
  });

  test('has() does not change the order; delete and clear remove', () => {
    const cache = new LRUCache<string, number>({ max: 2 });
    cache.set('a', 1).set('b', 2);
    cache.has('a');
    cache.set('c', 3);
    expect(cache.has('a')).toBe(false);
    expect(cache.delete('b')).toBe(true);
    expect(cache.get('b')).toBeUndefined();
    cache.clear();
    expect(cache.size).toBe(0);
  });
});

describe('debounce', () => {
  beforeEach(() => jest.useFakeTimers());
  afterEach(() => jest.useRealTimers());

  test('calls once, `wait` ms after the last call', () => {
    const fn = jest.fn();
    const debounced = debounce(fn, 100);
    debounced();
    jest.advanceTimersByTime(60);
    debounced();
    jest.advanceTimersByTime(60);
    expect(fn).not.toHaveBeenCalled();
    jest.advanceTimersByTime(40);
    expect(fn).toHaveBeenCalledTimes(1);
  });

  test('calls again after a later burst', () => {
    const fn = jest.fn();
    const debounced = debounce(fn, 100);
    debounced();
    jest.advanceTimersByTime(100);
    debounced();
    jest.advanceTimersByTime(100);
    expect(fn).toHaveBeenCalledTimes(2);
  });
});

describe('makeTmpFile', () => {
  test('creates an empty, private file in the temp dir with the prefix and postfix', async () => {
    const file = await makeTmpFile({ prefix: 'sftp-', postfix: '.php' });
    try {
      expect(path.dirname(file)).toBe(os.tmpdir());
      expect(path.basename(file)).toMatch(/^sftp-\d+-[0-9a-f]{12}\.php$/);
      const stat = fs.statSync(file);
      expect(stat.size).toBe(0);
      if (process.platform !== 'win32') {
        expect(stat.mode & 0o777).toBe(0o600); // eslint-disable-line no-bitwise
      }
    } finally {
      fs.unlinkSync(file);
    }
  });

  test('two calls give two files', async () => {
    const a = await makeTmpFile();
    const b = await makeTmpFile();
    expect(a).not.toBe(b);
    fs.unlinkSync(a);
    fs.unlinkSync(b);
  });
});
