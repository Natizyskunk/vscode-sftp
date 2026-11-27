jest.mock('vscode', () => {
  const base = require('../../../../test/helper/vscodeWithUri');
  class EventEmitter {
    listeners: Array<(e: any) => void> = [];
    event = (listener: (e: any) => void) => this.listeners.push(listener);
    fire(e: any) {
      this.listeners.forEach(l => l(e));
    }
  }
  const overrides = { EventEmitter, TreeItemCollapsibleState: { Collapsed: 1 } };
  return new Proxy(overrides, { get: (o, key) => (key in o ? o[key] : base[key]) });
});
const mockServices: any[] = [];
jest.mock('../../serviceManager', () => ({ getAllFileService: () => mockServices }));

import { FileType } from '../../../core';
import { UResource } from '../../../core';
import RemoteTreeData from '../treeDataProvider';

function fakeService(id: number, remotePath: string, files: string[], { broken = false } = {}) {
  const config = { host: 'example.com', port: 22, remotePath, remoteExplorer: { order: 0 } };
  const fs = {
    async list(dir: string) {
      const prefix = dir.replace(/\/+$/, '') + '/';
      return files
        .filter(f => f.startsWith(prefix) && !f.slice(prefix.length).replace(/\/$/, '').includes('/'))
        .map(f => ({ fspath: f.replace(/\/$/, ''), name: f.slice(prefix.length).replace(/\/$/, ''), type: f.endsWith('/') ? FileType.Directory : FileType.File }));
    },
  };
  return {
    id,
    name: `service ${id}`,
    getConfig() {
      if (broken) throw new Error('Config validation fail');
      return config;
    },
    getRemoteFileSystem: async () => fs,
  };
}

const itemFor = (id: number, fsPath: string, isDirectory: boolean) => ({
  resource: UResource.makeResource({ remote: { host: 'example.com', port: 22 }, remoteId: id, fsPath }),
  isDirectory,
});

function changes(tree: RemoteTreeData) {
  const fired: any[] = [];
  tree.onDidChangeTreeData(e => fired.push(e));
  return fired;
}

beforeEach(() => {
  mockServices.length = 0;
});

describe('Remote Explorer tree', () => {
  test('lookups and refreshes work before the view has been shown (ISSUES #20)', async () => {
    mockServices.push(fakeService(1, '/var/www', ['/var/www/a.txt']));
    const tree = new RemoteTreeData();
    expect(tree.findRoot(itemFor(1, '/var/www/a.txt', false).resource.uri)).toBeDefined();
    await expect(tree.refresh(itemFor(1, '/var/www/a.txt', false))).resolves.toBeUndefined();
  });

  test('refreshing a folder fires the instance the tree has shown (ISSUES #19)', async () => {
    mockServices.push(fakeService(1, '/var/www', ['/var/www/sub/', '/var/www/sub/x.txt']));
    const tree = new RemoteTreeData();
    const [root] = await tree.getChildren();
    const [sub] = await tree.getChildren(root);
    const fired = changes(tree);

    await tree.refresh(itemFor(1, '/var/www/sub', true));
    expect(fired[0]).toBe(sub);
  });

  test('with a trailing slash in remotePath, top-level changes refresh the root (ISSUES #38)', async () => {
    mockServices.push(fakeService(1, '/var/www/', ['/var/www/a.txt']));
    const tree = new RemoteTreeData();
    const [root] = await tree.getChildren();
    await tree.getChildren(root);
    const fired = changes(tree);

    await tree.refresh(itemFor(1, '/var/www/a.txt', false));
    expect(fired[0]).toBe(root);
  });

  test('roots have no parent (ISSUES #65)', async () => {
    mockServices.push(fakeService(1, '/var/www', []));
    const tree = new RemoteTreeData();
    const [root] = await tree.getChildren();
    await expect(tree.getParent(root)).resolves.toBeUndefined();
  });

  test('a config that fails to load does not hide the others (ISSUES #21)', async () => {
    mockServices.push(fakeService(1, '/a', [], { broken: true }), fakeService(2, '/b', []));
    const tree = new RemoteTreeData();
    const roots = await tree.getChildren();
    expect(roots.map(r => (r as any).explorerContext.id)).toEqual([2]);
  });
});
