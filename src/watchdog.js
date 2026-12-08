/*
 * Failure-only watchdog for a gluetun tunnel.
 *
 * It does not talk to gluetun or PIA itself. The caller injects two functions:
 *
 *   probe()   -> { reachable: boolean, publicIp?: string, error?: string }
 *                reachable=false means the control server could not be reached.
 *                reachable=true + empty publicIp means the tunnel is down.
 *
 *   refresh() -> Promise<result>
 *                Called only after `refreshAfter` consecutive empty public IPs.
 *                Throws on failure.
 *
 * The watchdog never runs two probes or two refreshes at once, and it applies a
 * cooldown after every refresh attempt (success or failure).
 */

const DEFAULTS = {
  intervalMs: 60 * 1000,
  refreshAfter: 3,
  cooldownMs: 30 * 60 * 1000,
};

function consoleLogger() {
  return {
    info: (message) => console.log(message),
    warn: (message) => console.warn(message),
    error: (message) => console.error(message),
  };
}

class Watchdog {
  constructor({
    id,
    name,
    probe,
    refresh,
    intervalMs = DEFAULTS.intervalMs,
    refreshAfter = DEFAULTS.refreshAfter,
    cooldownMs = DEFAULTS.cooldownMs,
    logger = consoleLogger(),
    now = () => Date.now(),
  }) {
    if (!id) throw new Error('Watchdog: missing id');
    if (typeof probe !== 'function') throw new Error('Watchdog: missing probe function');
    if (typeof refresh !== 'function') throw new Error('Watchdog: missing refresh function');

    this.id = String(id);
    this.name = name || `Instance ${id}`;
    this.probe = probe;
    this.refresh = refresh;
    this.intervalMs = Math.max(5000, Number(intervalMs) || DEFAULTS.intervalMs);
    this.refreshAfter = Math.max(1, Number(refreshAfter) || DEFAULTS.refreshAfter);
    this.cooldownMs = Math.max(0, Number(cooldownMs) || 0);
    this.logger = logger;
    this.now = now;

    this.status = {
      lastCheckAt: null,
      lastReachable: null,
      lastPublicIp: null,
      consecutiveFailures: 0,
      refreshing: false,
      lastRefreshAt: null,
      lastOutcome: null,
      lastError: null,
      nextAllowedAt: null,
    };

    this._timer = null;
    this._ticking = false;
    this._refreshing = false;
    this._nextAllowedAt = 0;
  }

  start() {
    if (this._timer) return false;
    this._timer = setInterval(() => {
      this._tick().catch((err) => {
        this.logger.error(`[watchdog:${this.id}] tick failed: ${err.message}`);
      });
    }, this.intervalMs);
    if (typeof this._timer.unref === 'function') {
      this._timer.unref();
    }
    this.logger.info(
      `[watchdog:${this.id}] started (every ${this.intervalMs}ms, `
      + `refresh after ${this.refreshAfter} empty checks)`,
    );
    return true;
  }

  stop() {
    if (!this._timer) return false;
    clearInterval(this._timer);
    this._timer = null;
    this.logger.info(`[watchdog:${this.id}] stopped`);
    return true;
  }

  isRunning() {
    return Boolean(this._timer);
  }

  getStatus() {
    return {
      id: this.id,
      name: this.name,
      enabled: true,
      intervalMs: this.intervalMs,
      refreshAfter: this.refreshAfter,
      cooldownMs: this.cooldownMs,
      ...this.status,
    };
  }

  async checkNow() {
    await this._tick();
    return this.getStatus();
  }

  async triggerNow({ ignoreCooldown = true, source = 'manual' } = {}) {
    if (this._refreshing) {
      return { started: false, ok: false, reason: 'refresh already in progress' };
    }
    if (!ignoreCooldown && this.now() < this._nextAllowedAt) {
      return {
        started: false,
        ok: false,
        reason: 'cooldown',
        nextAllowedAt: new Date(this._nextAllowedAt).toISOString(),
      };
    }
    return this._runRefresh(source);
  }

  async _tick() {
    if (this._ticking) return;
    this._ticking = true;
    try {
      let result;
      try {
        result = await this.probe();
      } catch (err) {
        result = { reachable: false, error: err.message };
      }

      const reachable = result?.reachable !== false;
      const publicIp = String(result?.publicIp || '').trim();

      this.status.lastCheckAt = new Date(this.now()).toISOString();
      this.status.lastReachable = reachable;

      if (!reachable) {
        // The control server is unreachable: we cannot tell whether the tunnel
        // is down, and we cannot apply a new key either. Reset the counter.
        this.status.consecutiveFailures = 0;
        this.status.lastError = result?.error || 'control server unreachable';
        return;
      }

      this.status.lastPublicIp = publicIp || null;
      this.status.lastError = null;

      if (publicIp) {
        if (this.status.consecutiveFailures > 0) {
          this.logger.info(`[watchdog:${this.id}] tunnel is back (public IP ${publicIp})`);
        }
        this.status.consecutiveFailures = 0;
        return;
      }

      this.status.consecutiveFailures += 1;
      this.logger.warn(
        `[watchdog:${this.id}] tunnel down: `
        + `${this.status.consecutiveFailures}/${this.refreshAfter} empty public-IP checks`,
      );

      if (this.status.consecutiveFailures < this.refreshAfter) {
        return;
      }
      if (this.now() < this._nextAllowedAt) {
        this.logger.info(
          `[watchdog:${this.id}] refresh cooldown active until `
          + `${new Date(this._nextAllowedAt).toISOString()}`,
        );
        return;
      }
      await this._runRefresh('auto');
    } finally {
      this._ticking = false;
    }
  }

  async _runRefresh(source) {
    if (this._refreshing) {
      return { started: false, ok: false, reason: 'refresh already in progress' };
    }

    this._refreshing = true;
    this.status.refreshing = true;
    this.status.lastRefreshAt = new Date(this.now()).toISOString();
    this.status.lastOutcome = 'running';
    this.status.lastError = null;

    // Apply the cooldown before the attempt, so a failure cannot retry in a loop.
    this._nextAllowedAt = this.now() + this.cooldownMs;
    this.status.nextAllowedAt = new Date(this._nextAllowedAt).toISOString();

    this.logger.info(`[watchdog:${this.id}] refreshing PIA WireGuard key (${source})`);

    try {
      const result = await this.refresh({ source });
      this.status.lastOutcome = 'success';
      this.status.consecutiveFailures = 0;
      this.status.lastError = null;
      this.logger.info(`[watchdog:${this.id}] refresh succeeded`);
      return { started: true, ok: true, result };
    } catch (err) {
      this.status.lastOutcome = 'failed';
      this.status.lastError = err.message;
      this.logger.error(`[watchdog:${this.id}] refresh failed: ${err.message}`);
      return { started: true, ok: false, error: err.message };
    } finally {
      this._refreshing = false;
      this.status.refreshing = false;
    }
  }
}

module.exports = { Watchdog, DEFAULTS };
