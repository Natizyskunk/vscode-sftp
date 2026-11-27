export interface StateSnapshot {
  profile: string | null;
}

type Listener = (state: StateSnapshot) => void;

class AppState {
  private _profile: string | null = null;
  private _listeners: Listener[] = [];

  get profile(): string | null {
    return this._profile;
  }

  set profile(newProfile: string | null) {
    if (this._profile === newProfile) {
      return;
    }

    this._profile = newProfile;
    const snapshot = this.getStateSnapshot();
    this._listeners.forEach(listener => listener(snapshot));
  }

  getStateSnapshot(): StateSnapshot {
    return {
      profile: this._profile,
    };
  }

  /** Call `listener` whenever the state changes. Returns a disposable that stops it. */
  subscribe(listener: Listener): { dispose(): void } {
    this._listeners.push(listener);
    return {
      dispose: () => {
        this._listeners = this._listeners.filter(l => l !== listener);
      },
    };
  }
}

export default AppState;
