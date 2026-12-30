/**
 * Orbit backdrop: a planet made of points. Two stacked canvases and a static fallback:
 *  - WebGL draws the points, and only when the camera, theme or size changes;
 *  - 2D draws the routes on top of it;
 *  - a single 2D projection of the same points replaces both if WebGL is unavailable.
 */
export interface GlobePin {
  id: string;
  lat: number;
  lon: number;
  /** Relative route emphasis, 0..1. */
  weight: number;
  /** Reachable but unused: a hollow mark, no route, a label only when asked for. */
  idle: boolean;
}

export interface GlobeState {
  /** Pin whose label is open. */
  focus: string | null;
  /** Left edge of the panel area; follows the sidebar. */
  left: number;
  light: boolean;
  animated: boolean;
  home: { lat: number; lon: number; city?: string };
  pins: GlobePin[];
}

type Vec = [number, number, number];
type Camera = { x: number; y: number; r: number };
type LabelBox = { x: number; y: number; w: number; h: number; dy: number; shift?: Animation };
type Rotation = { lon: number; sinLon: number; cosLon: number; sinLat: number; cosLat: number };

const RAD = Math.PI / 180;
// Resting view until a city or a route gives a better one.
const LON = 108;
const LAT = 19;
/** The origin sits a little above the middle of the planet. */
const TILT = 12;
const ZOOM_MAX = 1.35;
/** Left alone this long, a turned planet drifts back. */
const IDLE_MS = 5000;
const GROW = 0.9;
const FRAME_MS = 1000 / 30;
const ARC_STEPS = 72;
/** Points of the whole sphere; the sea keeps every seventh. */
const POINTS = 13000;

/** The planet's two inks on a light and a dark ground: land points, then routes and their ends. */
const INK = { light: { land: '#2C63FF', route: '#2C63FF' }, dark: { land: '#78A0FF', route: '#8FB0FF' } } as const;
const glsl = (hex: string) => `vec3(${[1, 3, 5].map(i => (parseInt(hex.slice(i, i + 2), 16) / 255).toFixed(3)).join()})`;

const VERTEX = `attribute vec4 p;uniform vec3 c;uniform vec2 size,lo,tilt;uniform float dpr,lt,quiet;varying vec4 col;
void main(){
 vec3 q=vec3(p.x*lo.y-p.z*lo.x,p.y,p.x*lo.x+p.z*lo.y);q=vec3(q.x,q.y*tilt.y-q.z*tilt.x,q.y*tilt.x+q.z*tilt.y);
 float dk=1.-lt,land=p.w;
 vec2 at=vec2(c.x+q.x*c.z,c.y-q.y*c.z);gl_Position=vec4(at.x/size.x*2.-1.,1.-at.y/size.y*2.,0.,1.);
 float f=smoothstep(-.12,.55,q.z),back=1.-smoothstep(-.35,.02,q.z);
 // One plain blue for the whole planet.
 vec3 k=mix(${glsl(INK.light.land)},${glsl(INK.dark.land)},dk);
 float al=mix(.09,.84,f)*land+(1.-land)*mix(.03,.18,f);al=mix(al,land*mix(.16,.22,dk),back);
 // The sidebar and the readings stay on clear ground.
 al=clamp(al,0.,1.)*smoothstep(quiet-60.,quiet+60.,at.x);
 gl_PointSize=dpr*pow(c.z/230.,.8)*mix(1.2,2.9,f)*mix(.62,1.,land);col=vec4(k*al,al);}`;
const FRAGMENT = 'precision mediump float;varying vec4 col;void main(){gl_FragColor=col*(1.-smoothstep(.36,.5,length(gl_PointCoord-.5)));}';

/** Evenly spread points, four numbers each: position and 1 for land, 0 for sea. */
function cloud(image: HTMLImageElement): Float32Array | null {
  const w = 1024, h = 512;
  const canvas = document.createElement('canvas');
  canvas.width = w;
  canvas.height = h;
  const g = canvas.getContext('2d', { willReadFrequently: true });
  if (!g || !image.naturalWidth) return null;
  g.drawImage(image, 0, 0, w, h);
  const map = g.getImageData(0, 0, w, h).data;
  const out: number[] = [];
  for (let i = 0; i < POINTS; i++) {
    const y = 1 - (2 * (i + 0.5)) / POINTS;
    const r = Math.sqrt(1 - y * y);
    const a = i * Math.PI * (3 - Math.sqrt(5));
    const x = r * Math.cos(a), z = r * Math.sin(a);
    const row = Math.min(h - 1, Math.floor((0.5 - Math.asin(y) / Math.PI) * h));
    const col = Math.min(w - 1, Math.floor((Math.atan2(x, z) / (2 * Math.PI) + 0.5) * w));
    const land = map[(row * w + col) * 4] < 128;
    if (land || i % 7 === 0) out.push(x, y, z, land ? 1 : 0);
  }
  return new Float32Array(out);
}

function toVec(lat: number, lon: number): Vec {
  const cos = Math.cos(lat * RAD);
  return [cos * Math.sin(lon * RAD), Math.sin(lat * RAD), cos * Math.cos(lon * RAD)];
}

/** Great-circle route lifted off the surface in proportion to its length. */
function route(path: string, a: Vec, b: Vec) {
  const w = Math.acos(Math.max(-1, Math.min(1, a[0] * b[0] + a[1] * b[1] + a[2] * b[2])));
  const s = Math.sin(w);
  const lift = Math.max(0.035, w * 0.17);
  const points = Array.from({ length: ARC_STEPS + 1 }, (_, i): Vec => {
    // Exact endpoints double as node and label anchors. Bake altitude into the arc.
    if (i === ARC_STEPS) return b;
    if (!i || w < 1e-7) return a;
    const t = i / ARC_STEPS;
    const scale = (1 + lift * Math.sin(Math.PI * t)) / s;
    const p = Math.sin((1 - t) * w) * scale;
    const q = Math.sin(t * w) * scale;
    return [a[0] * p + b[0] * q, a[1] * p + b[1] * q, a[2] * p + b[2] * q];
  });
  const projected = points.map((): Vec => [0, 0, 0]);
  const seen = new Uint8Array(points.length);
  return { path, points, projected, seen, valid: false, horizon: -1, grown: 0 };
}

// Keep the first fitting slot on equal distances, as in the stable sort,
// without building and sorting a new list on every collision in every frame.
function nearestLabelY(neighbours: LabelBox[], y: number, h: number, fits: (v: number) => boolean) {
  let best: number | undefined;
  let distance = Infinity;
  for (const b of neighbours) {
    for (let side = 0; side < 2; side++) {
      const v = side === 0 ? b.y + b.h + 4 : b.y - h - 4;
      const gap = Math.abs(v - y);
      if (gap < distance && fits(v)) {
        best = v;
        distance = gap;
      }
    }
  }
  return best;
}

/** Under the title bar and beside the readings, sinking behind the card. Mirrors .hero in pages.css. */
const TITLE = 52;
const HERO = 306;
/** Right end of the readings, measured from the panel area. */
const READINGS = 420;
function cameraFor({ left }: GlobeState, w: number): Camera {
  const span = w - left;
  const r = Math.max(140, Math.min(206, (span - 400) / 2.1));
  return { x: w - Math.max(r * 1.34, span * 0.31), y: TITLE + 216, r };
}

/** Magnifies around the open middle of the window, so what is being looked at stays put. */
function magnify(cam: Camera, zoom: number): Camera {
  const ay = cam.y - Math.sin(TILT * RAD) * cam.r;
  return { x: cam.x, y: ay + (cam.y - ay) * zoom, r: cam.r * zoom };
}

class Planet {
  private gl: WebGLRenderingContext | null = null;
  private loc: Record<string, WebGLUniformLocation | null> = {};
  private image = new Image();
  private points: Float32Array | null = null;
  private lost = false;
  private firstDraw = true;

  constructor(private canvas: HTMLCanvasElement, private source: string, private onReady: () => void) {
    this.image.onload = this.image.onerror = () => this.build();
    this.image.src = source;
  }

  get ready() {
    return !!this.gl && !this.gl.isContextLost();
  }

  lose() {
    this.lost = true;
    this.gl = null;
  }

  restore() {
    this.lost = false;
    if (this.image.complete && !this.retry()) this.build();
  }

  /** Load a failed local asset again on restoration or reopening, never on a timer. */
  retry() {
    if (this.lost || !this.image.complete || this.image.naturalWidth) return false;
    this.image.src = this.source;
    return true;
  }

  private build() {
    this.firstDraw = true;
    try {
      this.points ??= cloud(this.image);
      if (!this.lost && this.points) this.init(this.points);
    } catch {
      // Context creation, compilation or upload may throw instead of returning null.
      this.gl = null;
    }
    this.onReady();
  }

  private init(points: Float32Array) {
    const gl = this.canvas.getContext('webgl', { alpha: true, premultipliedAlpha: true, antialias: false, depth: false, powerPreference: 'low-power' });
    if (!gl || gl.isContextLost()) return;
    const program = gl.createProgram();
    const buffer = gl.createBuffer();
    if (!program || !buffer) return;
    for (const [type, source] of [[gl.VERTEX_SHADER, VERTEX], [gl.FRAGMENT_SHADER, FRAGMENT]] as const) {
      const shader = gl.createShader(type);
      if (!shader) return;
      gl.shaderSource(shader, source);
      gl.compileShader(shader);
      if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) return;
      gl.attachShader(program, shader);
    }
    gl.bindAttribLocation(program, 0, 'p');
    gl.linkProgram(program);
    if (!gl.getProgramParameter(program, gl.LINK_STATUS)) return;
    gl.useProgram(program);
    gl.bindBuffer(gl.ARRAY_BUFFER, buffer);
    gl.bufferData(gl.ARRAY_BUFFER, points, gl.STATIC_DRAW);
    gl.enableVertexAttribArray(0);
    gl.vertexAttribPointer(0, 4, gl.FLOAT, false, 0, 0);
    gl.enable(gl.BLEND);
    gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA);
    gl.clearColor(0, 0, 0, 0);
    for (const n of ['c', 'size', 'lo', 'tilt', 'dpr', 'lt', 'quiet']) this.loc[n] = gl.getUniformLocation(program, n);
    if (gl.getError() === gl.NO_ERROR && !gl.isContextLost()) this.gl = gl;
  }

  draw(cam: Camera, rot: Rotation, light: number, dpr: number, w: number, h: number, quiet: number) {
    const gl = this.gl;
    if (!gl || gl.isContextLost()) return false;
    gl.viewport(0, 0, this.canvas.width, this.canvas.height);
    gl.clear(gl.COLOR_BUFFER_BIT);
    gl.uniform3f(this.loc.c, cam.x, cam.y, cam.r);
    gl.uniform2f(this.loc.size, w, h);
    gl.uniform2f(this.loc.lo, rot.sinLon, rot.cosLon);
    gl.uniform2f(this.loc.tilt, rot.sinLat, rot.cosLat);
    gl.uniform1f(this.loc.dpr, dpr);
    gl.uniform1f(this.loc.lt, light);
    gl.uniform1f(this.loc.quiet, quiet);
    gl.drawArrays(gl.POINTS, 0, this.points!.length / 4);
    if (this.firstDraw && gl.getError() !== gl.NO_ERROR) return false;
    this.firstDraw = false;
    return !gl.isContextLost();
  }

  /** One still picture without WebGL; no routes, no turning. */
  drawStatic(canvas: HTMLCanvasElement, cam: Camera, rot: Rotation, light: boolean, dpr: number, w: number, h: number, quiet: number) {
    canvas.hidden = true;
    const g = canvas.getContext('2d');
    const { points } = this;
    if (!g || !points) return;
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
    g.scale(dpr, dpr);
    g.fillStyle = INK[light ? 'light' : 'dark'].land;
    const size = 1.9 * Math.pow(cam.r / 230, 0.8);
    for (let i = 0; i < points.length; i += 4) {
      const x = points[i] * rot.cosLon - points[i + 2] * rot.sinLon;
      const z = points[i] * rot.sinLon + points[i + 2] * rot.cosLon;
      const depth = points[i + 1] * rot.sinLat + z * rot.cosLat;
      if (depth < 0.02) continue;
      const px = cam.x + x * cam.r, py = cam.y - (points[i + 1] * rot.cosLat - z * rot.sinLat) * cam.r;
      const clear = Math.max(0, Math.min(1, (px - quiet + 60) / 120));
      g.globalAlpha = (points[i + 3] ? 0.7 : 0.14) * Math.min(1, 0.2 + depth * 1.6) * clear;
      g.fillRect(px, py, size, size);
    }
    canvas.hidden = false;
  }

  dispose() {
    this.image.onload = this.image.onerror = null;
    this.gl?.getExtension('WEBGL_lose_context')?.loseContext();
    this.gl = null;
  }
}

export class Globe {
  private planet: Planet;
  private ctx: CanvasRenderingContext2D | null;
  private w = 0;
  private h = 0;
  private dpr = 1;
  private cam: Camera | null = null;
  private light: number;
  private base0: Camera | null = null;
  private lon = LON;
  private lat = LAT;
  private rot: Rotation = { lon: 0, sinLon: 0, cosLon: 1, sinLat: 0, cosLat: 1 };
  private vLon = 0;
  private vLat = 0;
  private zoom = 1;
  private zoomGoal = 1;
  /** Turned by hand: ignore the resting view until left alone. */
  private free = false;
  private idle = 0;
  private drag: { x: number; y: number; t: number; travel: number } | null = null;
  /** Only pending and growing routes; a finished route keeps its cached geometry. */
  private born = new Map<string, number>();
  /** Regions whose route has been laid once; coming back to one simply shows it. */
  private laid = new Set<string>();
  private interactive = false;
  private labels = new WeakMap<HTMLElement, LabelBox>();
  private fast = false;
  private settling = false;
  private routes = new Map<string, ReturnType<typeof route>>();
  private raf = 0;
  private last = 0;
  private life = 0;
  private dirty = true;
  /** Routes or labels changed without the camera. */
  private stale = true;
  private visible = true;
  private observer: ResizeObserver;
  private abort = new AbortController();
  private reduced = window.matchMedia('(prefers-reduced-motion: reduce)');

  constructor(
    private base: HTMLCanvasElement,
    private fx: HTMLCanvasElement,
    private fallback: HTMLCanvasElement,
    land: string,
    private pinElement: (id: string) => HTMLElement | null,
    /** The pin under a tap, or null for the open sea. */
    private onTap: (id: string | null, x: number, y: number) => void,
    private onMenu: (id: string, x: number, y: number) => void,
    private state: GlobeState,
  ) {
    this.light = state.light ? 1 : 0;
    try {
      this.ctx = fx.getContext('2d');
    } catch {
      this.ctx = null;
    }
    this.planet = new Planet(base, land, () => this.invalidate());
    this.observer = new ResizeObserver(() => this.resize());
    this.observer.observe(base);
    const { signal } = this.abort;
    this.suspend();
    base.addEventListener('webglcontextlost', (e) => {
      e.preventDefault();
      this.planet.lose();
      this.suspend();
      this.invalidate();
    }, { signal });
    base.addEventListener('webglcontextrestored', () => this.planet.restore(), { signal });
    this.reduced.addEventListener('change', this.syncMotion, { signal });
    this.syncMotion();
    fx.addEventListener('pointerdown', (e) => {
      if (!this.interactive || e.button !== 0) return;
      this.drag = { x: e.clientX, y: e.clientY, t: e.timeStamp, travel: 0 };
      this.vLon = this.vLat = 0;
      this.hold();
      fx.setPointerCapture(e.pointerId);
    }, { signal });
    fx.addEventListener('pointermove', (e) => {
      const d = this.drag;
      if (!d || !this.cam) return;
      const dx = e.clientX - d.x;
      const dy = e.clientY - d.y;
      const dt = Math.max(4, e.timeStamp - d.t) / 1000;
      // The surface follows the pointer one to one.
      const deg = 1 / (this.cam.r * RAD);
      const lon = -dx * deg;
      const lat = dy * deg;
      this.lon += lon;
      this.lat = Math.max(-80, Math.min(75, this.lat + lat));
      this.vLon = this.vLon * 0.6 + (lon / dt) * 0.4;
      this.vLat = this.vLat * 0.6 + (lat / dt) * 0.4;
      this.drag = { x: e.clientX, y: e.clientY, t: e.timeStamp, travel: d.travel + Math.hypot(dx, dy) };
      this.hold();
    }, { signal });
    const release = (e: PointerEvent) => {
      const d = this.drag;
      this.drag = null;
      if (!d) return;
      if (e.timeStamp - d.t > 90) this.vLon = this.vLat = 0;
      if (d.travel < 4) this.onTap(this.pinAt(e), e.clientX, e.clientY);
      this.hold();
    };
    fx.addEventListener('pointerup', release, { signal });
    fx.addEventListener('pointercancel', release, { signal });
    fx.addEventListener('wheel', (e) => {
      if (!this.interactive) return;
      e.preventDefault();
      this.zoomGoal = Math.max(1, Math.min(ZOOM_MAX, this.zoomGoal * Math.exp(-e.deltaY * 0.0016)));
      this.hold();
    }, { signal, passive: false });
    fx.addEventListener('contextmenu', (e) => {
      const id = this.pinAt(e);
      if (id) this.onMenu(id, e.clientX, e.clientY);
    }, { signal });
    fx.addEventListener('mousemove', (e) => {
      if (!this.drag) fx.style.cursor = this.pinAt(e) ? 'pointer' : '';
    }, { signal });
    fx.addEventListener('dblclick', () => this.interactive && this.rest(), { signal });
    this.resize();
  }

  private pinAt(e: MouseEvent): string | null {
    const box = this.fx.getBoundingClientRect();
    let best: string | null = null;
    let near = 13;
    for (const pin of this.interactive ? this.state.pins : []) {
      const at = this.routes.get(pin.id)?.projected[ARC_STEPS];
      if (!at || at[2] < 0.02) continue;
      const far = Math.hypot(e.clientX - box.left - at[0], e.clientY - box.top - at[1]);
      if (far < near) [best, near] = [pin.id, far];
    }
    return best;
  }

  /** Never show or hit-test a route without a rendered planet underneath it. */
  private suspend() {
    this.fallback.hidden = true;
    this.interactive = false;
    this.base.style.visibility = this.fx.style.visibility = 'hidden';
    this.fx.style.opacity = '0';
    this.fx.parentElement!.inert = true;
    for (const pin of this.state.pins) {
      const el = this.pinElement(pin.id);
      if (el) {
        this.labels.get(el)?.shift?.cancel();
        this.labels.delete(el);
        el.style.visibility = 'hidden';
        el.style.opacity = '0';
        el.style.pointerEvents = 'none';
      }
    }
    this.drag = null;
    this.free = false;
    this.vLon = this.vLat = 0;
    window.clearTimeout(this.idle);
  }

  private syncMotion = () => {
    this.fx.parentElement!.toggleAttribute('data-still', this.still);
    this.invalidate();
  };

  set(next: GlobeState) {
    const prev = this.state;
    this.state = next;
    if (next.animated !== prev.animated) this.syncMotion();
    const viewChanged = next.left !== prev.left || next.light !== prev.light;
    const homeChanged = next.home.lat !== prev.home.lat || next.home.lon !== prev.home.lon || !!next.home.city !== !!prev.home.city;
    if (!this.interactive) {
      // The still picture is aimed too.
      if (viewChanged || homeChanged) this.invalidate();
      return;
    }
    const moved = homeChanged || next.pins.length !== prev.pins.length || next.pins.some((p, i) => {
      const old = prev.pins[i];
      return p.id !== old.id || p.lat !== old.lat || p.lon !== old.lon;
    });
    if (moved) this.plot();
    if (homeChanged) this.rest();
    else if (viewChanged) this.invalidate();
    else if (moved || next.focus !== prev.focus || next.pins.some((p, i) => p.weight !== prev.pins[i].weight || p.idle !== prev.pins[i].idle)) {
      this.stale = true;
      this.schedule();
    }
  }

  /** Gone from the overview: come back to a settled planet, not to the end of an old gesture. */
  leave() {
    this.drag = null;
    this.vLon = this.vLat = 0;
    this.rest();
    ({ lon: this.lon, lat: this.lat, zoom: this.zoom } = this.aim());
  }

  setVisible(visible: boolean) {
    if (visible && !this.visible && !this.interactive) this.planet.retry();
    this.visible = visible;
    if (visible) {
      this.invalidate();
    } else {
      cancelAnimationFrame(this.raf);
      this.raf = 0;
      this.last = 0;
    }
  }

  dispose() {
    this.abort.abort();
    this.observer.disconnect();
    cancelAnimationFrame(this.raf);
    window.clearTimeout(this.idle);
    this.planet.dispose();
  }

  /** The hand is on the planet; let go of it again after a while. */
  private hold() {
    this.free = true;
    window.clearTimeout(this.idle);
    this.idle = window.setTimeout(() => !this.drag && this.rest(), IDLE_MS);
    this.invalidate();
  }

  private get still() {
    return !this.state.animated || this.reduced.matches;
  }

  /** Back to the origin. */
  private rest() {
    window.clearTimeout(this.idle);
    this.free = false;
    this.zoomGoal = this.aim().zoom;
    this.invalidate();
  }

  /** The view answers to the origin and to the hand only: opening a label or changing nodes never turns it. */
  private aim(): { lon: number; lat: number; zoom: number } {
    const { home } = this.state;
    return home.city ? { lon: home.lon + 12, lat: Math.max(-80, Math.min(75, home.lat - TILT)), zoom: 1 } : { lon: LON, lat: LAT, zoom: 1 };
  }

  private plot() {
    const { home, pins } = this.state;
    for (const id of this.routes.keys()) {
      if (!pins.some((pin) => pin.id === id)) {
        this.routes.delete(id);
        this.born.delete(id);
      }
    }
    const origin = toVec(home.lat, home.lon);
    this.stale = true;
    pins.forEach((p, i) => {
      const path = `${home.lat},${home.lon}:${p.lat},${p.lon}`;
      if (this.routes.get(p.id)?.path === path) return;
      this.routes.set(p.id, route(path, origin, toVec(p.lat, p.lon)));
      if (this.laid.has(p.id)) return;
      this.laid.add(p.id);
      this.born.set(p.id, this.life + i * 0.07);
    });
  }

  private resize() {
    const w = this.base.clientWidth;
    const h = this.base.clientHeight;
    const dpr = Math.min(2, Math.max(1, window.devicePixelRatio || 1));
    if (!w || !h || (w === this.w && h === this.h && dpr === this.dpr)) return;
    this.w = w;
    this.h = h;
    this.dpr = dpr;
    for (const canvas of [this.base, this.fx]) {
      canvas.width = Math.round(w * this.dpr);
      canvas.height = Math.round(h * this.dpr);
    }
    // A resized window re-anchors at once; only page changes glide.
    this.base0 = cameraFor(this.state, w);
    this.cam = magnify(this.base0, this.zoom);
    this.invalidate();
  }

  private invalidate() {
    this.dirty = true;
    this.schedule();
  }

  private schedule() {
    if (!this.raf && this.visible) this.raf = requestAnimationFrame(this.frame);
  }

  private frame = (now: number) => {
    this.raf = 0;
    if (!this.cam || !this.w) return;
    const { rot, still } = this;
    const quiet = this.state.left + READINGS;
    const aimed = () => {
      rot.lon = this.lon * RAD;
      rot.sinLon = Math.sin(rot.lon);
      rot.cosLon = Math.cos(rot.lon);
      rot.sinLat = Math.sin(this.lat * RAD);
      rot.cosLat = Math.cos(this.lat * RAD);
    };
    if (!this.planet.ready || !this.ctx) {
      if (this.interactive) this.suspend();
      ({ lon: this.lon, lat: this.lat } = this.aim());
      aimed();
      this.planet.drawStatic(this.fallback, cameraFor(this.state, this.w), rot, this.state.light, this.dpr, this.w, this.h, quiet);
      return;
    }
    // Growing routes run at 30 fps; the camera follows the display.
    if (!still && !this.settling && !this.dirty && !this.fast && now - this.last < FRAME_MS - 2) {
      this.schedule();
      return;
    }
    // A new route starts at home even after a long gap with no frames.
    const dt = this.last ? Math.min(0.1, (now - this.last) / 1000) : 0;
    this.last = now;
    this.life += dt;

    if (!this.interactive) this.zoomGoal = this.aim().zoom;
    const moving = this.advance(still || !this.interactive, dt);
    // Also redraw the frame that snaps the last tiny camera gap to its target.
    const turned = this.dirty || moving || this.fast;
    if (turned) {
      aimed();
      for (const line of this.routes.values()) line.valid = false;
      let rendered = false;
      try {
        rendered = this.planet.draw(this.cam, rot, this.light, this.dpr, this.w, this.h, quiet);
      } catch {
        // A driver can fail the first draw even after a successful link.
      }
      if (!rendered) {
        this.planet.lose();
        this.suspend();
        this.invalidate();
        return;
      }
    }
    if (!this.interactive) {
      this.fallback.hidden = true;
      this.base.style.visibility = this.fx.style.visibility = '';
      this.fx.parentElement!.inert = false;
      this.interactive = true;
      this.plot();
    }
    this.dirty = false;
    this.fast = !still && moving;
    const redraw = turned || this.stale || this.settling || this.born.size > 0;
    for (const [id, start] of this.born) {
      if (!still && this.life < start + GROW) continue;
      this.born.delete(id);
    }
    this.stale = false;
    if (redraw) this.settling = this.drawRoutes(still);
    if (!still && (moving || this.settling || this.born.size)) this.schedule();
    else this.last = 0;
  };

  /** Eases camera, theme and the planet's rotation; returns whether anything still moves. */
  private advance(still: boolean, dt: number): boolean {
    const cam = this.base0!;
    const goal = cameraFor(this.state, this.w);
    const lightGoal = this.state.light ? 1 : 0;
    const ease = still ? 1 : 1 - Math.pow(0.84, dt * 60);
    let moving = false;
    for (const k of ['x', 'y', 'r'] as const) {
      const gap = goal[k] - cam[k];
      if (Math.abs(gap) < 0.2) cam[k] = goal[k];
      else {
        cam[k] += gap * ease;
        moving = true;
      }
    }
    if (Math.abs(lightGoal - this.light) < 0.01) this.light = lightGoal;
    else {
      this.light += (lightGoal - this.light) * (still ? 1 : 1 - Math.pow(0.88, dt * 60));
      moving = true;
    }
    if (Math.abs(this.zoomGoal - this.zoom) < 0.002) this.zoom = this.zoomGoal;
    else {
      this.zoom += (this.zoomGoal - this.zoom) * (still ? 1 : 1 - Math.pow(0.9, dt * 60));
      moving = true;
    }
    this.cam = magnify(cam, this.zoom);
    return this.turn(still, dt) || moving;
  }

  private turn(still: boolean, dt: number): boolean {
    if (this.drag) return false;
    if (this.free) {
      // Thrown: keeps its momentum and slows down on its own.
      if (still || Math.hypot(this.vLon, this.vLat) < 0.4) {
        this.vLon = this.vLat = 0;
        return false;
      }
      this.lon += this.vLon * dt;
      this.lat = Math.max(-80, Math.min(75, this.lat + this.vLat * dt));
      const keep = Math.pow(0.955, dt * 60);
      this.vLon *= keep;
      this.vLat *= keep;
      return true;
    }
    const { lon, lat } = this.aim();
    const gapLon = ((((lon - this.lon) % 360) + 540) % 360) - 180;
    const gapLat = lat - this.lat;
    if (still || (Math.hypot(gapLon, gapLat) < 0.03 && Math.hypot(this.vLon, this.vLat) < 0.1)) {
      const settled = gapLon === 0 && gapLat === 0;
      this.lon = lon;
      this.lat = lat;
      this.vLon = this.vLat = 0;
      return !settled && still;
    }
    // A slightly under-damped spring: arrives with a breath of overshoot.
    this.vLon += (gapLon * 22 - this.vLon * 8) * dt;
    this.vLat += (gapLat * 22 - this.vLat * 8) * dt;
    this.lon += this.vLon * dt;
    this.lat += this.vLat * dt;
    return true;
  }

  /** Project in place and test occlusion in unit-sphere coordinates. */
  private project(v: Vec, out: Vec): boolean {
    const cam = this.cam!;
    const { sinLon, cosLon, sinLat, cosLat } = this.rot;
    const x = v[0] * cosLon - v[2] * sinLon;
    const z = v[0] * sinLon + v[2] * cosLon;
    const y = v[1] * cosLat - z * sinLat;
    out[0] = cam.x + x * cam.r;
    out[1] = cam.y - y * cam.r;
    out[2] = v[1] * sinLat + z * cosLat;
    return out[2] > 0 || x * x + y * y > 1;
  }

  private dot(x: number, y: number, r: number, alpha: number, fill: string) {
    const g = this.ctx!;
    g.globalAlpha = alpha;
    g.fillStyle = fill;
    g.beginPath();
    g.arc(x, y, r, 0, 7);
    g.fill();
  }

  private drawRoutes(still: boolean): boolean {
    const g = this.ctx;
    if (!g) return false;
    const { pins } = this.state;
    // No need to clear a hidden full-DPR canvas on each backdrop frame.
    if (!pins.length) {
      if (this.fx.style.opacity !== '0') this.fx.style.opacity = '0';
      return false;
    }
    if (this.fx.style.opacity) this.fx.style.opacity = '';
    const light = this.light > 0.5;
    g.setTransform(this.dpr, 0, 0, this.dpr, 0, 0);
    g.globalAlpha = 1;
    g.clearRect(0, 0, this.w, this.h);
    g.lineCap = 'round';
    g.lineJoin = 'round';
    g.globalCompositeOperation = light ? 'source-over' : 'lighter';
    for (const pin of pins) this.drawRoute(pin, light);
    this.drawNode(this.routes.get(pins[0].id)!.projected[0], INK[light ? 'light' : 'dark'].route, 3.6, light);
    for (const pin of pins) {
      if (!this.born.has(pin.id)) {
        this.drawNode(this.routes.get(pin.id)!.projected[ARC_STEPS], INK[light ? 'light' : 'dark'].route, 3, light, pin.idle && pin.id !== this.state.focus);
      }
    }
    g.globalAlpha = 1;
    g.globalCompositeOperation = 'source-over';
    return this.placeLabels(still);
  }

  private placeLabels(still: boolean): boolean {
    const { pins, focus, left } = this.state;
    let settling = false;
    // Below the window keys, above the card, beside the readings.
    const top = 40, right = this.w - 14, bottom = Math.min(this.h, TITLE + HERO) - 6;
    const taken: LabelBox[] = [{ x: left, y: top, w: READINGS, h: bottom - top, dy: 0 }];
    const selected = pins.find((p) => p.id === focus);
    const order = selected && selected !== pins[0] ? [selected, ...pins.filter((p) => p !== selected)] : pins;
    for (const pin of order) {
      const el = this.pinElement(pin.id);
      if (!el) continue;
      const open = pin.id === focus;
      // .orbit-pin always lays out at 196 × 118. Only its top-left clip is interactive.
      const w = open ? 196 : 132, h = open ? 118 : 30;
      const line = this.routes.get(pin.id)!;
      const at = line.projected[ARC_STEPS];
      // With home behind the planet there is no point of disappearance; the mark itself is still there.
      const spot = at[2] > 0.08 || (line.horizon < 0 && at[2] > 0.02) ? at : line.projected[line.horizon];
      const ax = spot ? spot[0] + 14 : 0;
      const ay = spot ? spot[1] - 15 : 0;
      const inView = open || (!pin.idle && ax >= left && ay >= top - 20 && ay + 30 <= bottom + 20);
      // To the other side of its mark when the edge is near.
      const flipped = ax + w > right && spot ? spot[0] - 14 - w : ax;
      // An open card is taller than the gaps beside the readings: keep it clear of them.
      const x = Math.max(open ? Math.min(right - w, left + READINGS + 4) : left, Math.min(right - w, flipped));
      const y = Math.max(top, Math.min(bottom - h, ay));
      const neighbours = taken.filter((b) => x < b.x + b.w + 4 && x + w + 4 > b.x);
      const fits = (v: number) => v >= top && v + h <= bottom &&
        neighbours.every((b) => v >= b.y + b.h + 4 || v + h + 4 <= b.y);
      // Try both sides of every occupied slot, nearest first. The selected card goes first.
      const target = fits(y) ? y : nearestLabelY(neighbours, y, h, fits);
      const shown = spot && inView && line.grown > 0.85 && x + w <= right && target != null;
      const prev = this.labels.get(el);
      const style = el.style;
      if (style.visibility) style.visibility = '';
      if (style.opacity !== (shown ? '1' : '0')) {
        style.opacity = shown ? '1' : '0';
        style.pointerEvents = shown ? 'auto' : 'none';
      }
      if (!shown || still) prev?.shift?.cancel();
      if (!shown) {
        if (prev) this.labels.delete(el);
        continue;
      }
      const offset = target - y;
      const old = prev?.dy ?? offset;
      const eased = old + (offset - old) * 0.2;
      const dy = !still && !open && Math.abs(offset - old) > 0.5 && fits(y + eased) ? eased : offset;
      if (dy !== offset) settling = true;
      const tx = Math.round(x * 10) / 10;
      const ty = Math.round((y + dy) * 10) / 10;
      if (!prev || prev.w !== w) style.zIndex = open ? '3' : '';
      if (!prev || tx !== prev.x || ty !== prev.y) {
        style.transform = `translate(${tx}px, ${ty}px)`;
        if (prev && prev.w !== w && !still) {
          // Match the clip reveal at the edges. Only the change of box is eased;
          // the separate camera transform keeps tracking the pin without lag.
          prev.shift = el.animate({ translate: [`${prev.x - tx}px ${prev.y - ty}px`, '0px 0px'] }, {
            duration: 320, easing: 'cubic-bezier(0.22, 1, 0.36, 1)', composite: 'add',
          });
        }
      }
      const box = prev ?? { x: tx, y: ty, w, h, dy };
      box.x = tx;
      box.y = ty;
      box.w = w;
      box.h = h;
      box.dy = dy;
      if (!prev) this.labels.set(el, box);
      taken.push(box);
    }
    return settling;
  }

  /** 0..1 of a new route already laid; routes grow out of home. */
  private grown(id: string): number {
    const start = this.born.get(id);
    if (start === undefined) return 1;
    const t = Math.max(0, Math.min(1, (this.life - start) / GROW));
    return 1 - Math.pow(1 - t, 3);
  }

  private drawRoute(pin: GlobePin, light: boolean) {
    const g = this.ctx!;
    const line = this.routes.get(pin.id)!;
    const { projected: points, seen } = line;
    if (!line.valid) {
      // Far regions are labelled at the first disappearance behind the planet.
      line.horizon = ARC_STEPS;
      for (let i = 0; i <= ARC_STEPS; i++) {
        seen[i] = this.project(line.points[i], points[i]) ? 1 : 0;
        if (!seen[i] && line.horizon === ARC_STEPS) line.horizon = i - 1;
      }
      line.valid = true;
    }
    line.grown = this.grown(pin.id);
    const reach = Math.ceil(line.grown * ARC_STEPS);
    if (!reach || pin.idle) return;
    g.beginPath();
    for (let i = 0; i <= reach; i++) {
      if (!seen[i]) continue;
      const p = points[i];
      if (i && seen[i - 1]) g.lineTo(p[0], p[1]);
      else g.moveTo(p[0], p[1]);
    }
    const strength = 0.45 + Math.min(0.55, pin.weight * 1.3);
    const color = INK[light ? 'light' : 'dark'].route;
    const stroke = (width: number, color: string, a: number) => {
      g.strokeStyle = color;
      g.lineWidth = width;
      g.globalAlpha = a;
      g.stroke();
    };
    stroke(1.5, color, 0.6 + strength * 0.4);

    if (line.grown < 1 && seen[reach]) {
      const tip = points[reach];
      this.dot(tip[0], tip[1], 2.2, 1, color);
    }
  }

  private drawNode(p: Vec, color: string, r: number, light: boolean, hollow = false) {
    if (p[2] < 0.02) return;
    if (hollow) {
      const g = this.ctx!;
      this.dot(p[0], p[1], r, 1, light ? '#fff' : '#171D2A');
      g.strokeStyle = color;
      g.lineWidth = 1.5;
      g.globalAlpha = 0.75;
      g.stroke();
      return;
    }
    this.dot(p[0], p[1], r * 1.9, 0.18, color);
    this.dot(p[0], p[1], r, 1, light ? color : '#fff');
  }
}
