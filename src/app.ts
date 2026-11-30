import LRUCache from './helper/lruCache';
import StatusBarItem from './ui/statusBarItem';
import { COMMAND_STATUS_BAR_CLICK } from './constants';
import AppState from './modules/appState';
import RemoteExplorer from './modules/remoteExplorer';

interface App {
  fsCache: LRUCache<string, string>;
  state: AppState;
  sftpBarItem: StatusBarItem;
  remoteExplorer?: RemoteExplorer;
}

const app: App = Object.create(null);

app.state = new AppState();
app.sftpBarItem = new StatusBarItem(
  () => {
    if (app.state.profile) {
      return `SFTP: ${app.state.profile}`;
    } else {
      return 'SFTP';
    }
  },
  'SFTP',
  COMMAND_STATUS_BAR_CLICK
);
app.fsCache = new LRUCache<string, string>({ max: 6 });

export default app;
