/**
 * VEKLOM Embeddable Modular Widget SDK (<veklom-agent-box>)
 * Zero-dependency ES Module Custom Element supporting up to 16 concurrent
 * sandboxed instances with automatic IntersectionObserver throttling and
 * monotonic Epoch postMessage governance.
 */
const MAX_INSTANCES = 16;
const activePool = new Map();

class VeklomAgentBoxElement extends HTMLElement {
  static get observedAttributes() {
    return ['cartridge', 'grid', 'mode', 'locale', 'instance-id', 'host-origin'];
  }

  constructor() {
    super();
    this.attachShadow({mode: 'open'});
    this._iframe = null;
    this._observer = null;
    this._lastEpoch = 0;
    this._instanceId = '';
  }

  connectedCallback() {
    this._instanceId =
      (this.getAttribute('instance-id') || `veklom-box-${activePool.size + 1}`).replace(
        /[^a-zA-Z0-9_-]/g,
        '',
      );
    if (!activePool.has(this._instanceId) && activePool.size >= MAX_INSTANCES) {
      this.shadowRoot.innerHTML = `<div style="display:flex;align-items:center;justify-content:center;height:100%;background:#0B1219;color:#F59E0B;font-family:monospace;font-size:12px;border:1px solid #0B4F6C;border-radius:6px;padding:12px;">VEKLOM Pool Cap Reached (${MAX_INSTANCES}/${MAX_INSTANCES})</div>`;
      return;
    }
    activePool.set(this._instanceId, this);
    this._render();
    this._setupVisibilityThrottle();
  }

  disconnectedCallback() {
    activePool.delete(this._instanceId);
    if (this._observer) {
      this._observer.disconnect();
      this._observer = null;
    }
  }

  attributeChangedCallback() {
    if (this.isConnected && activePool.has(this._instanceId)) {
      this._render();
    }
  }

  sendEpochCommand(eCmd, action) {
    if (!Number.isInteger(eCmd) || eCmd <= this._lastEpoch) {
      return {allowed: false, httpStatus: 423};
    }
    this._lastEpoch = eCmd;
    if (this._iframe && this._iframe.contentWindow) {
      this._iframe.contentWindow.postMessage(
        {__veklomEmbedEpoch: true, instanceId: this._instanceId, eCmd, action},
        '*',
      );
    }
    return {allowed: true, httpStatus: 200};
  }

  _buildUrl() {
    const origin = (this.getAttribute('host-origin') || (window.location.origin + '/agent-box')).replace(/\/$/, '');
    const params = new URLSearchParams();
    params.set('embed', '1');
    params.set('instance', this._instanceId);
    if (this.getAttribute('cartridge')) params.set('cartridge', this.getAttribute('cartridge'));
    if (this.getAttribute('grid')) params.set('grid', this.getAttribute('grid'));
    if (this.getAttribute('mode')) params.set('mode', this.getAttribute('mode'));
    if (this.getAttribute('locale')) params.set('locale', this.getAttribute('locale'));
    return `${origin}/?${params.toString()}`;
  }

  _render() {
    const src = this._buildUrl();
    this.shadowRoot.innerHTML = `
      <style>
        :host { display: block; width: 100%; height: 420px; border: 1px solid #0B4F6C; border-radius: 6px; overflow: hidden; background: #0B1219; }
        iframe { width: 100%; height: 100%; border: 0; display: block; }
      </style>
      <iframe title="VEKLOM Agent In A Box (${this._instanceId})" src="${src}" allow="clipboard-write"></iframe>
    `;
    this._iframe = this.shadowRoot.querySelector('iframe');
  }

  _setupVisibilityThrottle() {
    if (typeof IntersectionObserver === 'undefined') return;
    this._observer = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (this._iframe && this._iframe.contentWindow) {
            this._iframe.contentWindow.postMessage(
              {__veklomEmbedVisibility: true, visible: entry.isIntersecting},
              '*',
            );
          }
        }
      },
      {threshold: 0.05},
    );
    this._observer.observe(this);
  }
}

if (!customElements.get('veklom-agent-box')) {
  customElements.define('veklom-agent-box', VeklomAgentBoxElement);
}

export {VeklomAgentBoxElement, MAX_INSTANCES};
