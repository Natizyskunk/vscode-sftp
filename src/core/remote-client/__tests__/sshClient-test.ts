import SSHClient from '../sshClient';

describe('closing jump hosts (ISSUES #62)', () => {
  test('they are closed last-connected-first, every time', () => {
    const client = new SSHClient({} as any);
    const order: string[] = [];
    (client as any)._client = { end: () => undefined };
    (client as any).hoppingClients = ['first', 'second', 'third'].map(name => ({ end: () => order.push(name) }));

    client.end();
    client.end();
    expect(order).toEqual(['third', 'second', 'first', 'third', 'second', 'first']);
  });
});
