/**
 * A small least-recently-used cache: at most `max` entries, and `get`/`set` make an entry
 * the most recent. A Map keeps insertion order, so its first key is the least recent.
 */
export default class LRUCache<K, V> {
  private readonly max: number;
  private readonly map = new Map<K, V>();

  constructor({ max }: { max: number }) {
    this.max = max;
  }

  has(key: K): boolean {
    return this.map.has(key);
  }

  get(key: K): V | undefined {
    if (!this.map.has(key)) {
      return undefined;
    }
    const value = this.map.get(key) as V;
    this.map.delete(key);
    this.map.set(key, value);
    return value;
  }

  set(key: K, value: V): this {
    this.map.delete(key);
    this.map.set(key, value);
    if (this.map.size > this.max) {
      this.map.delete(this.map.keys().next().value as K);
    }
    return this;
  }

  delete(key: K): boolean {
    return this.map.delete(key);
  }

  clear(): void {
    this.map.clear();
  }

  get size(): number {
    return this.map.size;
  }
}
