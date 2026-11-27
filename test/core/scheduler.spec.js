const Scheduler = require('../../src/core/scheduler').default;

const randomInt = function(min, max) {
  if (max === undefined) {
    max = min;
    min = 0;
  }

  if (typeof min !== 'number' || typeof max !== 'number') {
    throw new TypeError('Expected all arguments to be numbers');
  }

  return Math.floor(Math.random() * (max - min + 1) + min);
};
const timers = new Set();
const delay = millisecends =>
  new Promise(resolve => {
    const timer = setTimeout(() => {
      timers.delete(timer);
      resolve();
    }, millisecends);
    timers.add(timer);
  });
const fixture = Symbol('fixture');

const wrapTask = fn => ({
  run: fn,
});

describe('scheduler', () => {
  // some tests never await their long-running tasks
  afterAll(() => {
    timers.forEach(timer => clearTimeout(timer));
    timers.clear();
  });

  test('.add()', () => {
    let result;
    const queue = new Scheduler();
    queue.add({
      run: () => {
        result = 1;
      },
    });
    queue.add(wrapTask(async () => fixture));
    expect(queue.size).toEqual(0);
    expect(queue.pendingCount).toEqual(2);
    expect(result).toEqual(1);
  });

  test('.add() - limited concurrency', () => {
    const queue = new Scheduler({ concurrency: 2 });
    queue.add(async () => fixture);
    queue.add(wrapTask(async () => delay(100).then(() => fixture)));
    queue.add(wrapTask(async () => fixture));
    expect(queue.size).toEqual(1);
    expect(queue.pendingCount).toEqual(2);
  });

  test('.add() - concurrency: 1', done => {
    const input = [[10, 30], [20, 20], [30, 10]];

    const startTime = new Date().getTime();
    const queue = new Scheduler({ concurrency: 1 });
    input.forEach(([val, ms]) => queue.add(wrapTask(() => delay(ms).then(() => val))));
    queue.onIdle(() => {
      const time = new Date().getTime() - startTime;
      // At least the sum of the delays (60 ms) proves the tasks ran one at a time;
      // the upper bound is loose because other test suites may run in parallel.
      expect(50 <= time && time <= 1000).toBeTruthy();
      done();
    });
  });

  test('.add() - concurrency: 5', done => {
    const concurrency = 5;
    const queue = new Scheduler({ concurrency });
    let running = 0;

    new Array(50).fill(0).forEach(() =>
      queue.add(
        wrapTask(async () => {
          running++;
          expect(running <= concurrency).toBeTruthy();
          expect(queue.pendingCount <= concurrency).toBeTruthy();
          await delay(randomInt(0, 30));
          running--;
        })
      )
    );

    queue.onIdle(done);
  });

  test('.add() - priority', done => {
    const result = [];
    const queue = new Scheduler({ concurrency: 1 });
    queue.add(wrapTask(async () => result.push(0)), { priority: 0 });
    queue.add(wrapTask(async () => result.push(1)), { priority: 1 });
    queue.add(wrapTask(async () => result.push(2)), { priority: 1 });
    queue.add(wrapTask(async () => result.push(3)), { priority: 2 });
    queue.onIdle(() => {
      expect(result).toEqual([0, 3, 1, 2]);
      done();
    });
  });

  test('.addAll()', () => {
    const queue = new Scheduler();
    const fn = async () => fixture;
    const fns = [fn, fn];
    queue.addAll(fns.map(wrapTask));
    expect(queue.size).toEqual(0);
    expect(queue.pendingCount).toEqual(2);
  });

  test('onTaskDone', done => {
    const queue = new Scheduler({ concurrency: 1 });
    const result = [];
    const tasks = [{ run: () => delay(10) }, { run: () => 'sync 1' }, { run: () => 'sync 2' }];
    queue.addAll(tasks);
    queue.onTaskDone((err, t) => {
      expect(err).toBeNull();

      result.push(t);
      if (queue.size === 0 && queue.pendingCount === 0) {
        expect(result).toEqual(tasks);
        done();
      }
    });
  });

  test('onTaskDone(error)', done => {
    const queue = new Scheduler({ concurrency: 2 });
    const task = { run: () => Promise.reject(new Error('error')) };
    queue.add(task);
    queue.onTaskDone((err, t) => {
      expect(err).toBeDefined();
      expect(err.message).toEqual('error');
      expect(t).toBe(task);
      done();
    });
  });

  test('onIdle', done => {
    const queue = new Scheduler({ concurrency: 1 });
    const result = [];
    queue.add(wrapTask(() => delay(10).then(_ => result.push(1))));
    queue.add(wrapTask(() => delay(20).then(_ => result.push(2))));
    queue.add(wrapTask(() => delay(30).then(_ => result.push(3))));
    queue.onIdle(() => {
      expect(result).toEqual([1, 2, 3]);
      done();
    });
  });

  test('enforce number in options.concurrency', () => {
    expect(() => {
      new Scheduler({ concurrency: 0 });
    }).toThrow(TypeError);
    expect(() => {
      new Scheduler({ concurrency: undefined });
    }).toThrow(TypeError);
    expect(() => {
      new Scheduler({ concurrency: 1 });
    }).not.toThrow();
    expect(() => {
      new Scheduler({ concurrency: 10 });
    }).not.toThrow();
    expect(() => {
      new Scheduler({ concurrency: Infinity });
    }).not.toThrow();
  });

  test('autoStart: false', () => {
    const queue = new Scheduler({ concurrency: 2, autoStart: false });

    queue.add(wrapTask(() => delay(20000)));
    queue.add(wrapTask(() => delay(20000)));
    queue.add(wrapTask(() => delay(20000)));
    queue.add(wrapTask(() => delay(20000)));
    expect(queue.size).toEqual(4);
    expect(queue.pendingCount).toEqual(0);
    expect(queue.isRunning).toEqual(false);

    queue.start();
    expect(queue.size).toEqual(2);
    expect(queue.pendingCount).toEqual(2);
    expect(queue.isRunning).toEqual(true);
  });

  test('.pause()', () => {
    const queue = new Scheduler({ concurrency: 2 });

    queue.pause();
    queue.add(wrapTask(() => delay(20000)));
    queue.add(wrapTask(() => delay(20000)));
    queue.add(wrapTask(() => delay(20000)));
    queue.add(wrapTask(() => delay(20000)));
    queue.add(wrapTask(() => delay(20000)));
    expect(queue.size).toEqual(5);
    expect(queue.pendingCount).toEqual(0);
    expect(queue.isRunning).toEqual(false);

    queue.start();
    expect(queue.size).toEqual(3);
    expect(queue.pendingCount).toEqual(2);
    expect(queue.isRunning).toEqual(true);

    queue.add(wrapTask(() => delay(20000)));
    queue.pause();
    expect(queue.size).toEqual(4);
    expect(queue.pendingCount).toEqual(2);
    expect(queue.isRunning).toEqual(false);

    queue.start();
    expect(queue.size).toEqual(4);
    expect(queue.pendingCount).toEqual(2);
    expect(queue.isRunning).toEqual(true);
  });

  test('.add() sync/async mixed tasks', () => {
    const queue = new Scheduler({ concurrency: 1 });
    queue.add(wrapTask(() => 'sync 1'));
    queue.add(wrapTask(() => delay(1000)));
    queue.add(wrapTask(() => 'sync 2'));
    queue.add(wrapTask(() => fixture));
    expect(queue.size).toEqual(3);
    expect(queue.pendingCount).toEqual(1);
  });

  test('.addAll() sync/async mixed tasks', () => {
    const queue = new Scheduler();
    const fns = [() => 'sync 1', () => delay(2000), () => 'sync 2', async () => fixture];
    queue.addAll(fns.map(wrapTask));
    expect(queue.size).toEqual(0);
    expect(queue.pendingCount).toEqual(4);
  });
});

describe('listeners (ISSUES #61)', () => {
  test('a listener that throws does not stop the queue', done => {
    const queue = new Scheduler({ concurrency: 1, autoStart: false });
    const ran = [];
    queue.onTaskDone(() => {
      throw new Error('bad listener');
    });
    queue.add({ run: () => Promise.resolve(ran.push(1)) });
    queue.add({ run: () => Promise.resolve(ran.push(2)) });
    queue.onceIdle(() => {
      expect(ran).toEqual([1, 2]);
      done();
    });
    queue.start();
  });
});
