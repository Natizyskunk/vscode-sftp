import { isPathInside, toRemotePath } from '../paths';

describe('isPathInside (ISSUES #55)', () => {
  test('a folder and the paths inside it', () => {
    expect(isPathInside('/srv/app', '/srv/app', { sep: '/' })).toBe(true);
    expect(isPathInside('/srv/app/x/y', '/srv/app', { sep: '/' })).toBe(true);
    expect(isPathInside('/srv/app/x', '/srv/app/', { sep: '/' })).toBe(true);
  });

  test('a sibling that only shares a prefix is outside', () => {
    expect(isPathInside('/srv/app2/x', '/srv/app', { sep: '/' })).toBe(false);
  });

  test('ignoreCase', () => {
    expect(isPathInside('C:\\Work\\App\\x', 'c:\\work\\app', { ignoreCase: true, sep: '\\' })).toBe(true);
    expect(isPathInside('/Work/App/x', '/work/app', { sep: '/' })).toBe(false);
  });
});

describe('toRemotePath for files that do not exist locally (ISSUES #27)', () => {
  const realPlatform = process.platform;
  afterEach(() => Object.defineProperty(process, 'platform', { value: realPlatform }));

  test.each(['darwin', 'win32'])('does not throw on %s', platform => {
    Object.defineProperty(process, 'platform', { value: platform });
    expect(toRemotePath('/nonexistent/project/remote-only.txt', '/nonexistent/project', '/var/www')).toBe('/var/www/remote-only.txt');
  });
});
