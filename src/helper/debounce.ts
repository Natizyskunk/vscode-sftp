/**
 * Call `fn` once, `wait` ms after the last call to the returned function (trailing edge
 * only). Every call in the meantime restarts the wait.
 */
export function debounce(fn: () => void, wait: number): () => void {
  let timer: ReturnType<typeof setTimeout> | undefined;
  return () => {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
    timer = setTimeout(() => {
      timer = undefined;
      fn();
    }, wait);
  };
}
