/**
 * Orbit backdrop. Two stacked canvases and a static fallback:
 *  - WebGL draws the planet, and only when the camera, theme or size changes;
 *  - 2D draws routes, at most 30 fps and only while something is moving.
 *  - a cached 2D projection replaces both if WebGL or its textures are unavailable.
 */
export interface GlobePin {
  id: string;
  lat: number;
  lon: number;
  /** Relative emphasis for the animation only, 0..1. */
  weight: number;
}

export interface GlobeState {
  /** `home` shows the open planet and lets it be turned; `page` lowers it behind the panels. */
  view: 'home' | 'page';
  /** Pin the camera flies to; null looks at China. */
  focus: string | null;
  /** Left edge of the panel area; follows the sidebar. */
  left: number;
  light: boolean;
  animated: boolean;
  /** Download rate in MB/s; drives how fast the light travels. */
  flow: number;
  home: { lat: number; lon: number };
  pins: GlobePin[];
}

type Vec = [number, number, number];
type Camera = { x: number; y: number; r: number };

const RAD = Math.PI / 180;
// Looking straight at China; the home region sits in the open middle of the window.
const LON = 108;
const LAT = -2;
/** Latitude difference between the planet's centre and the open middle of the window. */
const TILT = 33;
const ZOOM_MAX = 2;
/** Left alone this long, a turned planet drifts back. */
const IDLE_MS = 5000;
const GROW = 0.9;
/** How far the planet steps back behind a page's panels. */
const DIM = 0.42;
const FRAME_MS = 1000 / 30;
const ARC_STEPS = 72;

const VERTEX = 'attribute vec2 a;void main(){gl_Position=vec4(a,0.,1.);}';
const FRAGMENT = `precision highp float;
uniform vec2 c;uniform float R,lo,la,lt,dpr,h,dm;uniform sampler2D tn,tw,tp;
const float PI=3.14159265;
vec3 rot(vec3 v){float s=sin(la),k=cos(la);return vec3(v.x,v.y*k+v.z*s,-v.y*s+v.z*k);}
float hash(vec2 p){return fract(sin(dot(p,vec2(12.9898,78.233)))*43758.5453);}
void main(){
 vec2 f=vec2(gl_FragCoord.x,h*dpr-gl_FragCoord.y)/dpr;vec2 p=(f-c)/R;p.y=-p.y;float r=length(p);
 vec3 L=normalize(vec3(-.22,.60,.77));vec2 d=r>0.?p/r:vec2(0.);float side=mix(.42,1.,smoothstep(-.35,1.,d.y));
 vec3 nightBg=vec3(.014,.024,.05)+vec3(.012,.026,.055)*(1.-f.y/h);
 vec3 dayBg=mix(vec3(.955,.972,.992),vec3(.86,.915,.975),f.y/h);vec3 col=mix(nightBg,dayBg,lt);
 if(lt<.5){float s=hash(floor(f/2.));if(s>.9988&&r>1.02)col+=vec3(.55,.65,.85)*fract(s*7919.)*.6;}
 float aa=1.5/(R*dpr);float o=max(r-1.,0.);
 vec3 halo=(vec3(.13,.34,.82)*exp(-o*10.)*.30+vec3(.42,.68,1.)*exp(-o*60.)*.40)*side;
 col=mix(col+halo,mix(col,vec3(1.),exp(-o*16.)*.75),lt);
 if(r<1.+aa){
  float z=sqrt(max(0.,1.-r*r));vec3 n=vec3(p,z),e=rot(n);
  float lat=asin(clamp(e.y,-1.,1.)),lon=atan(e.x,e.z)+lo;vec2 uv=vec2(fract(lon/(2.*PI)+.5),.5-lat/PI);
  vec3 nt=texture2D(tn,uv).rgb;float w=texture2D(tw,uv).r,t=texture2D(tp,uv).r,tx=texture2D(tp,uv+vec2(.0008)).r;
  float city=smoothstep(.13,.52,dot(nt,vec3(.35,.4,.25)));float fr=pow(1.-z,2.6),dif=.5+.5*dot(n,L);
  vec3 a=mix(vec3(.058,.080,.125),vec3(.016,.040,.092),w)+(1.-w)*(t*.12+(t-tx)*.55)*vec3(.6,.75,1.);
  a*=mix(.40,1.30,dif*dif);
  a+=(pow(1.-z,3.)*vec3(.12,.33,.78)*.70+pow(1.-z,11.)*vec3(.55,.78,1.)*.60)*side;
  a+=(city*vec3(1.5,1.10,.68)*1.25+city*city*vec3(.9,.84,.7))*mix(.5,1.,z);
  vec3 b=mix(vec3(.985,.992,1.),vec3(.70,.835,.975),w)+(1.-w)*(t-tx)*vec3(1.0);b*=mix(.90,1.03,dif);
  b=mix(b,vec3(.96,.985,1.),fr*.85);b-=(1.-w)*(1.-smoothstep(0.,.12,t))*vec3(.035,.02,.0);
  col=mix(col,mix(a,b,lt),smoothstep(1.+aa,1.-aa,r));
 }
 // Quiet side for the sidebar and readings, and a step back behind panels; dithered here so neither shows bands.
 float v=1.-smoothstep(0.,620.,f.x);v=1.-(1.-.94*v)*(1.-dm);
 col=mix(col,mix(vec3(.0157,.0275,.055),vec3(.914,.941,.976),lt),v);
 col+=(hash(f*dpr)-.5)/255.;gl_FragColor=vec4(col,1.);}`;

function toVec(lat: number, lon: number): Vec {
  return [
    Math.cos(lat * RAD) * Math.sin(lon * RAD),
    Math.sin(lat * RAD),
    Math.cos(lat * RAD) * Math.cos(lon * RAD),
  ];
}

/** Great-circle route lifted off the surface in proportion to its length. */
function route(path: string, a: Vec, b: Vec): { path: string; points: [Vec, number][]; span: number; projected?: Vec[] } {
  const w = Math.acos(Math.max(-1, Math.min(1, a[0] * b[0] + a[1] * b[1] + a[2] * b[2])));
  const s = Math.sin(w) || 1;
  const lift = Math.max(0.035, w * 0.17);
  const points: [Vec, number][] = Array.from({ length: ARC_STEPS + 1 }, (_, i) => {
    const t = i / ARC_STEPS;
    const p = Math.sin((1 - t) * w) / s;
    const q = Math.sin(t * w) / s;
    return [[a[0] * p + b[0] * q, a[1] * p + b[1] * q, a[2] * p + b[2] * q], 1 + lift * Math.sin(Math.PI * t)];
  });
  return { path, points, span: w };
}

/** Camera per view; anchored to the panel area so the planet grows with the window. */
function cameraFor({ view, left }: GlobeState, w: number, h: number): Camera {
  const span = w - left - 12;
  const s = Math.min(span / 862, (h - 118) / 692);
  return view === 'home'
    ? { x: left + span * 0.5615, y: h * 0.699, r: 436 * s }
    : { x: left + span * 0.6, y: h + 130 * s, r: 560 * s };
}

/** Magnifies around the open middle of the window, so what is being looked at stays put. */
function magnify(cam: Camera, zoom: number): Camera {
  const ay = cam.y - Math.sin(TILT * RAD) * cam.r;
  return { x: cam.x, y: ay + (cam.y - ay) * zoom, r: cam.r * zoom };
}

/** Sample the existing maps once per fallback theme, never per frame or window resize.
 * Same inverse orthographic projection as FRAGMENT, fixed at the resting view. */
function staticSphere(images: HTMLImageElement[], light: boolean): HTMLCanvasElement | null {
  const size = 1024;
  const canvas = document.createElement('canvas');
  canvas.width = size * 2;
  canvas.height = size;
  const g = canvas.getContext('2d', { willReadFrequently: true });
  if (!g) return null;
  const sample = (image: HTMLImageElement) => {
    if (!image.naturalWidth) return null;
    g.drawImage(image, 0, 0, size * 2, size);
    return g.getImageData(0, 0, size * 2, size).data;
  };
  const water = sample(images[1]);
  const relief = sample(images[2]);
  const night = light ? null : sample(images[0]);
  if (!water && !relief && !night) return null;
  canvas.width = size;
  const sphere = g.createImageData(size, size);
  const pixels = sphere.data;
  const sin = Math.sin(LAT * RAD), cos = Math.cos(LAT * RAD);
  for (let row = 0; row < size; row++) {
    const y = 1 - (row + 0.5) * 2 / size;
    for (let col = 0; col < size; col++) {
      const x = (col + 0.5) * 2 / size - 1;
      const d = 1 - x * x - y * y;
      if (d <= 0) continue;
      const z = Math.sqrt(d);
      const u = Math.atan2(x, z * cos - y * sin) / (2 * Math.PI) + LON / 360 + 0.5;
      const v = 0.5 - Math.asin(y * cos + z * sin) / Math.PI;
      const i = 4 * (Math.floor(v * size) * size * 2 + Math.floor((u % 1) * size * 2));
      const t = relief?.[i] ?? 0;
      const sea = water ? water[i] / 255 : t > 0 ? 0 : 1;
      const ridge = (t - (relief?.[i + 4] ?? t)) * (1 - sea);
      const sun = 0.5 + 0.5 * (-0.22 * x + 0.60 * y + 0.77 * z);
      const rim = (1 - z) ** 3;
      const p = 4 * (row * size + col);
      if (light) {
        const shade = (0.90 + 0.13 * sun) * (1 - rim);
        pixels[p] = (251 - 73 * sea + ridge) * shade + 245 * rim;
        pixels[p + 1] = (253 - 40 * sea + ridge) * shade + 251 * rim;
        pixels[p + 2] = (255 - 6 * sea + ridge) * shade + 255 * rim;
      } else {
        const land = (1 - sea) * (11 + t * 0.12) + ridge * 0.55;
        const shade = 0.4 + 0.9 * sun * sun;
        const city = Math.max(0, (night?.[i] ?? 0) - 33) * (0.5 + z);
        pixels[p] = (4 + land * 0.8) * shade + 56 * rim + 3 * city;
        pixels[p + 1] = (10 + land) * shade + 106 * rim + 2.2 * city;
        pixels[p + 2] = (23 + land) * shade + 192 * rim + 1.4 * city;
      }
      pixels[p + 3] = 255;
    }
  }
  g.putImageData(sphere, 0, 0);
  return canvas;
}

class Planet {
  private gl: WebGLRenderingContext | null = null;
  private loc: Record<string, WebGLUniformLocation | null> = {};
  private images: HTMLImageElement[];
  private loaded = 0;
  private lost = false;
  private firstDraw = true;
  private fallback?: { light: boolean; sphere: HTMLCanvasElement | null };

  constructor(
    private canvas: HTMLCanvasElement,
    private textures: [string, string, string],
    private onReady: () => void,
  ) {
    this.images = textures.map((src) => {
      const image = new Image();
      image.onload = image.onerror = () => {
        if (++this.loaded === textures.length) this.build();
      };
      image.src = src;
      return image;
    });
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
    if (this.loaded === this.images.length && !this.retryImages()) this.build();
  }

  /** Retry a failed local asset on restoration or reopening, never on a timer. */
  retryImages() {
    if (this.lost || this.loaded !== this.images.length) return false;
    this.images.forEach((image, i) => {
      if (!image.naturalWidth) {
        this.loaded--;
        image.src = this.textures[i];
      }
    });
    return this.loaded < this.images.length;
  }

  private build() {
    this.firstDraw = true;
    this.fallback = undefined;
    try {
      if (!this.lost && this.images.every((img) => img.naturalWidth)) this.init();
    } catch {
      // Context creation, compilation or texture upload may throw instead of returning null.
      this.gl = null;
    }
    this.onReady();
  }

  private init() {
    const gl = this.canvas.getContext('webgl', { alpha: true, antialias: false, powerPreference: 'low-power' });
    if (!gl || gl.isContextLost()) return;
    const program = gl.createProgram();
    if (!program) return;
    for (const [type, source] of [[gl.VERTEX_SHADER, VERTEX], [gl.FRAGMENT_SHADER, FRAGMENT]] as const) {
      const shader = gl.createShader(type);
      if (!shader) return;
      gl.shaderSource(shader, source);
      gl.compileShader(shader);
      if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) return;
      gl.attachShader(program, shader);
    }
    gl.linkProgram(program);
    if (!gl.getProgramParameter(program, gl.LINK_STATUS)) return;
    gl.useProgram(program);
    const buffer = gl.createBuffer();
    if (!buffer) return;
    gl.bindBuffer(gl.ARRAY_BUFFER, buffer);
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
    const attr = gl.getAttribLocation(program, 'a');
    gl.enableVertexAttribArray(attr);
    gl.vertexAttribPointer(attr, 2, gl.FLOAT, false, 0, 0);
    for (const n of ['c', 'R', 'lo', 'la', 'lt', 'dpr', 'h', 'dm']) this.loc[n] = gl.getUniformLocation(program, n);
    for (const [i, name] of ['tn', 'tw', 'tp'].entries()) {
      const texture = gl.createTexture();
      if (!texture) return;
      gl.activeTexture(gl.TEXTURE0 + i);
      gl.bindTexture(gl.TEXTURE_2D, texture);
      gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGB, gl.RGB, gl.UNSIGNED_BYTE, this.images[i]);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.REPEAT);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
      gl.uniform1i(gl.getUniformLocation(program, name), i);
    }
    if (gl.getError() === gl.NO_ERROR && !gl.isContextLost()) this.gl = gl;
  }

  draw(cam: Camera, lon: number, lat: number, light: number, dim: number, dpr: number, h: number) {
    const gl = this.gl;
    if (!gl || gl.isContextLost()) return false;
    gl.viewport(0, 0, this.canvas.width, this.canvas.height);
    gl.uniform2f(this.loc.c, cam.x, cam.y);
    gl.uniform1f(this.loc.R, cam.r);
    gl.uniform1f(this.loc.lo, lon * RAD);
    gl.uniform1f(this.loc.la, lat * RAD);
    gl.uniform1f(this.loc.lt, light);
    gl.uniform1f(this.loc.dpr, dpr);
    gl.uniform1f(this.loc.h, h);
    gl.uniform1f(this.loc.dm, dim);
    gl.drawArrays(gl.TRIANGLES, 0, 3);
    if (this.firstDraw && gl.getError() !== gl.NO_ERROR) return false;
    this.firstDraw = false;
    this.fallback = undefined;
    return !gl.isContextLost();
  }

  drawStatic(canvas: HTMLCanvasElement, state: GlobeState, w: number, h: number) {
    canvas.hidden = true;
    if (this.loaded !== this.images.length) return;
    const { light } = state;
    try {
      if (!this.fallback || this.fallback.light !== light) this.fallback = { light, sphere: staticSphere(this.images, light) };
      const { sphere } = this.fallback;
      const g = canvas.getContext('2d');
      if (!g || !sphere) return;
      canvas.width = w;
      canvas.height = h;
      const { x, y, r } = cameraFor(state, w, h);
      g.globalAlpha = state.view === 'home' ? 1 : 1 - DIM;
      g.drawImage(sphere, x - r, y - r, r * 2, r * 2);
      // Quiet the part behind the dashboard readings, just as in the shader.
      const fade = g.createLinearGradient(0, 0, 620, 0);
      fade.addColorStop(0, light ? '#e9f0f9f0' : '#04070ef0');
      fade.addColorStop(1, 'transparent');
      g.globalCompositeOperation = 'source-atop';
      g.fillStyle = fade;
      g.fillRect(0, 0, w, h);
      canvas.hidden = false;
    } catch {
      // No readable map or no 2D renderer: keep the window background alone.
      this.fallback = { light, sphere: null };
    }
  }

  dispose() {
    for (const image of this.images) image.onload = image.onerror = null;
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
  private dim: number;
  private base0: Camera | null = null;
  private lon = LON;
  private lat = LAT;
  private vLon = 0;
  private vLat = 0;
  private zoom = 1;
  private zoomGoal = 1;
  /** Turned by hand: ignore the resting view until left alone. */
  private free = false;
  private idle = 0;
  private drag: { x: number; y: number; t: number; travel: number } | null = null;
  private ripples: { at: Vec; t: number }[] = [];
  private born = new Map<string, number>();
  private interactive = false;
  private nudge = new Map<string, number>();
  private fast = false;
  private routes = new Map<string, ReturnType<typeof route>>();
  private raf = 0;
  private last = 0;
  private clock = 0;
  private life = 0;
  private dirty = true;
  private visible = true;
  private observer: ResizeObserver;
  private abort = new AbortController();
  private reduced = window.matchMedia('(prefers-reduced-motion: reduce)');

  constructor(
    private base: HTMLCanvasElement,
    private fx: HTMLCanvasElement,
    private fallback: HTMLCanvasElement,
    textures: [string, string, string],
    private pinElement: (id: string) => HTMLElement | null,
    private onTap: () => void,
    private state: GlobeState,
  ) {
    this.light = state.light ? 1 : 0;
    this.dim = state.view === 'home' ? 0 : DIM;
    try {
      this.ctx = fx.getContext('2d');
    } catch {
      this.ctx = null;
    }
    this.planet = new Planet(base, textures, () => this.invalidate());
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
      if (!this.interactive || e.button !== 0 || this.state.view !== 'home') return;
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
      if (d.travel < 4) {
        const at = this.unproject(e.offsetX, e.offsetY);
        if (at) this.ripples = [...this.ripples.slice(-4), { at, t: performance.now() }];
        this.onTap();
      }
      this.hold();
    };
    fx.addEventListener('pointerup', release, { signal });
    fx.addEventListener('pointercancel', release, { signal });
    fx.addEventListener('wheel', (e) => {
      if (!this.interactive || this.state.view !== 'home') return;
      e.preventDefault();
      this.zoomGoal = Math.max(1, Math.min(ZOOM_MAX, this.zoomGoal * Math.exp(-e.deltaY * 0.0016)));
      this.hold();
    }, { signal, passive: false });
    fx.addEventListener('dblclick', () => this.interactive && this.rest(), { signal });
    this.resize();
  }

  /** Never show or hit-test a route without a rendered planet underneath it. */
  private suspend() {
    this.interactive = false;
    this.base.style.visibility = this.fx.style.visibility = 'hidden';
    this.fx.style.opacity = '0';
    this.fx.parentElement!.inert = true;
    for (const pin of this.state.pins) {
      const el = this.pinElement(pin.id);
      if (el) {
        el.style.visibility = 'hidden';
        el.style.opacity = '0';
        el.style.pointerEvents = 'none';
      }
    }
    this.drag = null;
    this.free = false;
    this.vLon = this.vLat = 0;
    this.ripples = [];
    window.clearTimeout(this.idle);
  }

  private syncMotion = () => {
    this.fx.parentElement!.toggleAttribute('data-still', !this.state.animated || this.reduced.matches);
    this.invalidate();
  };

  set(next: GlobeState) {
    const prev = this.state;
    this.state = next;
    if (next.animated !== prev.animated) this.syncMotion();
    const viewChanged = next.view !== prev.view || next.left !== prev.left || next.light !== prev.light;
    if (!this.interactive) {
      if (viewChanged) this.invalidate();
      return;
    }
    const moved = next.home.lat !== prev.home.lat || next.home.lon !== prev.home.lon ||
      next.pins.length !== prev.pins.length || next.pins.some((p, i) => {
        const old = prev.pins[i];
        return p.id !== old.id || p.lat !== old.lat || p.lon !== old.lon;
      });
    if (moved) this.plot();
    if (next.focus !== prev.focus || next.view !== prev.view) this.rest();
    else if (viewChanged) this.invalidate();
    else if (moved || next.pins.some((p, i) => p.weight !== prev.pins[i].weight)) this.schedule();
  }

  setVisible(visible: boolean) {
    if (visible && !this.visible && !this.interactive) this.planet.retryImages();
    this.visible = visible;
    if (visible) this.invalidate();
    else {
      cancelAnimationFrame(this.raf);
      this.raf = 0;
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

  /** Back to the resting view: China, or the pin being looked at. */
  private rest() {
    window.clearTimeout(this.idle);
    this.free = false;
    this.zoomGoal = this.aim().zoom;
    this.invalidate();
  }

  /** Frames home and the focused pin together: close pairs get closer, far ones share the horizon. */
  private aim(): { lon: number; lat: number; zoom: number } {
    const pin = this.state.view === 'home' ? this.state.pins.find((p) => p.id === this.state.focus) : undefined;
    if (!pin) return { lon: LON, lat: LAT, zoom: 1 };
    const a = toVec(this.state.home.lat, this.state.home.lon);
    const b = toVec(pin.lat, pin.lon);
    const m: Vec = [a[0] + b[0], a[1] + b[1], a[2] + b[2]];
    const n = Math.hypot(...m) || 1;
    const gap = 2 * Math.acos(Math.min(1, n / 2));
    return {
      lon: Math.atan2(m[0], m[2]) / RAD,
      lat: Math.asin(m[1] / n) / RAD - TILT + gap * 2,
      zoom: Math.max(1, Math.min(1.65, 1.75 - gap * 0.55)),
    };
  }

  private plot() {
    const { home, pins } = this.state;
    for (const id of this.routes.keys()) {
      if (!pins.some((pin) => pin.id === id)) {
        this.routes.delete(id);
        this.born.delete(id);
        this.nudge.delete(id);
      }
    }
    pins.forEach((p, i) => {
      const path = `${home.lat},${home.lon}:${p.lat},${p.lon}`;
      if (this.routes.get(p.id)?.path === path) return;
      this.routes.set(p.id, route(path, toVec(home.lat, home.lon), toVec(p.lat, p.lon)));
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
    this.base0 = cameraFor(this.state, w, h);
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
    if (!this.planet.ready || !this.ctx) {
      if (this.interactive) this.suspend();
      this.planet.drawStatic(this.fallback, this.state, this.w, this.h);
      return;
    }
    const still = !this.state.animated || this.reduced.matches;
    if (!still && !this.dirty && !this.fast && now - this.last < FRAME_MS - 2) {
      this.schedule();
      return;
    }
    const dt = Math.min(0.1, (now - this.last) / 1000);
    this.last = now;
    this.life += dt;
    this.clock += dt * (0.7 + Math.min(18, this.state.flow) / 18);

    if (!this.interactive) this.zoomGoal = this.aim().zoom;
    const moving = this.advance(still || !this.interactive, dt);
    if (this.dirty || moving) {
      // Particle-only frames reuse the screen projection as well as the geographic path.
      for (const line of this.routes.values()) line.projected = undefined;
      let rendered = false;
      try {
        rendered = this.planet.draw(this.cam, this.lon, this.lat, this.light, this.dim, this.dpr, this.h);
      } catch {
        // A driver can fail the first draw even after a successful link.
      }
      if (!rendered) {
        this.planet.lose();
        this.suspend();
        this.planet.drawStatic(this.fallback, this.state, this.w, this.h);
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
    // Hands-on motion runs at the display's rate; idle routes stay at 30.
    this.fast = moving;
    if (still) this.ripples = [];
    this.drawRoutes(still, now);
    if (!still && (moving || this.ripples.length > 0 || this.state.pins.length > 0)) this.schedule();
  };

  /** Eases camera, theme and the planet's rotation; returns whether anything still moves. */
  private advance(still: boolean, dt: number): boolean {
    const cam = this.base0!;
    const goal = cameraFor(this.state, this.w, this.h);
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
    const dimGoal = this.state.view === 'home' ? 0 : DIM;
    if (Math.abs(dimGoal - this.dim) < 0.004) this.dim = dimGoal;
    else {
      this.dim += (dimGoal - this.dim) * ease;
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

  private project(v: Vec, alt = 1): Vec {
    const cam = this.cam!;
    const lo = this.lon * RAD;
    const la = this.lat * RAD;
    const x = v[0] * Math.cos(lo) - v[2] * Math.sin(lo);
    const z = v[0] * Math.sin(lo) + v[2] * Math.cos(lo);
    const y = v[1] * Math.cos(la) - z * Math.sin(la);
    return [cam.x + x * alt * cam.r, cam.y - y * alt * cam.r, (v[1] * Math.sin(la) + z * Math.cos(la)) * alt];
  }

  private unproject(px: number, py: number): Vec | null {
    const cam = this.cam!;
    const x = (px - cam.x) / cam.r;
    const y = (cam.y - py) / cam.r;
    const d = 1 - x * x - y * y;
    if (d <= 0) return null;
    const lo = this.lon * RAD;
    const la = this.lat * RAD;
    const f = Math.sqrt(d);
    const z = f * Math.cos(la) - y * Math.sin(la);
    return [
      x * Math.cos(lo) + z * Math.sin(lo),
      y * Math.cos(la) + f * Math.sin(la),
      z * Math.cos(lo) - x * Math.sin(lo),
    ];
  }

  private dot(x: number, y: number, r: number, alpha: number, fill: string) {
    const g = this.ctx!;
    g.globalAlpha = alpha;
    g.fillStyle = fill;
    g.beginPath();
    g.arc(x, y, r, 0, 7);
    g.fill();
  }

  private drawRoutes(still: boolean, now: number) {
    const g = this.ctx;
    if (!g) return;
    const { pins, home } = this.state;
    const light = this.light > 0.5;
    g.setTransform(this.dpr, 0, 0, this.dpr, 0, 0);
    g.globalAlpha = 1;
    g.clearRect(0, 0, this.w, this.h);
    this.drawRipples(now, light);
    // A canvas that was only cleared may keep showing its last frame, so an empty one is hidden outright.
    this.fx.style.opacity = pins.length || this.ripples.length ? '' : '0';
    if (!pins.length) return;
    g.lineCap = 'round';
    g.lineJoin = 'round';
    g.globalCompositeOperation = light ? 'source-over' : 'lighter';
    pins.forEach((pin, i) => this.drawRoute(pin, i, light, still));
    this.drawNode(toVec(home.lat, home.lon), light ? '#c86a00' : '#ffc07a', 3.4, 1, 0, light, still);
    pins.forEach((pin, i) => {
      if (this.grown(pin.id, still) >= 1) {
        this.drawNode(toVec(pin.lat, pin.lon), light ? '#1672ee' : '#8fcbff', 3, 1, 0.3 * i, light, still);
      }
    });
    this.placeLabels(still);
    g.globalAlpha = 1;
    g.globalCompositeOperation = 'source-over';
  }

  private placeLabels(still: boolean) {
    const { pins, focus, left } = this.state;
    // Below the title and above the 220px overview panels, with their 12px inset and 4px gap.
    const top = 60, right = this.w - 12, bottom = this.h - 236;
    const taken: { x: number; y: number; w: number; h: number }[] = [];
    const selected = pins.find((p) => p.id === focus);
    const order = selected ? [selected, ...pins.filter((p) => p !== selected)] : pins;
    for (const pin of order) {
      const el = this.pinElement(pin.id);
      if (!el) continue;
      const open = pin.id === focus;
      // Reserve the final CSS box, never the mid-transition offsetWidth/Height.
      const w = open ? 196 : 112, h = open ? 118 : 30;
      const at = this.project(toVec(pin.lat, pin.lon));
      const spot = at[2] > 0.08 ? at : this.horizon(pin.id);
      const ax = spot ? spot[0] + 14 : 0;
      const ay = spot ? spot[1] - 15 : 0;
      const inView = open || (ax >= left && ay >= top - 20 && ay + 30 <= bottom + 20);
      const x = Math.max(left, Math.min(right - w, ax));
      const y = Math.max(top, Math.min(bottom - h, ay));
      const neighbours = taken.filter((b) => x < b.x + b.w + 4 && x + w + 4 > b.x);
      const fits = (v: number) => v >= top && v + h <= bottom &&
        neighbours.every((b) => v >= b.y + b.h + 4 || v + h + 4 <= b.y);
      // Try both sides of every occupied slot, nearest first. The selected card goes first.
      const target = fits(y) ? y : neighbours.flatMap((b) => [b.y + b.h + 4, b.y - h - 4])
        .filter(fits).sort((a, b) => Math.abs(a - y) - Math.abs(b - y))[0];
      const shown = spot && inView && this.grown(pin.id, still) > 0.85 && x + w <= right && target != null;
      el.style.visibility = '';
      el.style.opacity = shown ? '1' : '0';
      el.style.pointerEvents = shown ? 'auto' : 'none';
      el.style.zIndex = open ? '3' : '';
      if (!shown) continue;
      const offset = target - y;
      const old = this.nudge.get(pin.id) ?? offset;
      const eased = old + (offset - old) * 0.2;
      const dy = !still && !open && Math.abs(offset - old) > 0.5 && fits(y + eased) ? eased : offset;
      this.nudge.set(pin.id, dy);
      taken.push({ x, y: y + dy, w, h });
      // Percentages use the actual transitioning box (including spring overshoot) without layout reads.
      const tx = (still ? x : Math.max(left, ax)).toFixed(1);
      const ty = (!still && open ? Math.max(top, ay) : y + dy).toFixed(1);
      el.style.transform = `translate(min(${tx}px, ${right}px - 100%), min(${ty}px, ${bottom}px - 100%))`;
    }
  }

  /** 0..1 of a new route already laid; routes grow out of home. */
  private grown(id: string, still: boolean): number {
    const t = still ? 1 : Math.max(0, Math.min(1, (this.life - (this.born.get(id) ?? 0)) / GROW));
    return 1 - Math.pow(1 - t, 3);
  }

  private drawRipples(now: number, light: boolean) {
    const g = this.ctx!;
    this.ripples = this.ripples.filter((r) => now - r.t < 900);
    for (const { at, t } of this.ripples) {
      const p = this.project(at);
      if (p[2] <= 0.02) continue;
      const u = 1 - Math.pow(1 - (now - t) / 900, 3);
      g.globalAlpha = (1 - u) * 0.7;
      g.strokeStyle = light ? '#1672ee' : '#a9d8ff';
      g.lineWidth = 1.4;
      g.beginPath();
      // Lies on the surface: flattened towards the edge of the planet.
      g.ellipse(p[0], p[1], 6 + u * 44, (6 + u * 44) * Math.max(0.25, p[2]), Math.atan2(p[1] - this.cam!.y, p[0] - this.cam!.x) + Math.PI / 2, 0, 7);
      g.stroke();
    }
  }

  /** Where a route disappears behind the planet; far regions are labelled there. */
  private horizon(id: string): Vec | null {
    const cam = this.cam!;
    let last: Vec | null = null;
    for (const p of this.routes.get(id)?.projected ?? []) {
      if (p[2] <= 0 && Math.hypot(p[0] - cam.x, p[1] - cam.y) <= cam.r) break;
      last = p;
    }
    return last;
  }

  private drawRoute(pin: GlobePin, index: number, light: boolean, still: boolean) {
    const g = this.ctx!;
    const cam = this.cam!;
    const line = this.routes.get(pin.id);
    if (!line) return;
    const points = line.projected ??= line.points.map(([v, alt]) => this.project(v, alt));
    const grown = this.grown(pin.id, still);
    const reach = Math.ceil(grown * ARC_STEPS);
    if (!reach) return;
    const seen = (p: Vec) => p[2] > 0 || Math.hypot(p[0] - cam.x, p[1] - cam.y) > cam.r;
    const strength = 0.45 + Math.min(0.55, pin.weight * 1.3);
    const glow = light ? '#1672ee' : '#6fbaff';
    const stroke = (width: number, color: string, a: number) => {
      g.strokeStyle = color;
      g.lineWidth = width;
      g.globalAlpha = a;
      g.beginPath();
      let pen = false;
      for (let i = 0; i <= reach; i++) {
        const p = points[i];
        if (seen(p)) {
          if (pen) g.lineTo(p[0], p[1]);
          else g.moveTo(p[0], p[1]);
          pen = true;
        } else pen = false;
      }
      g.stroke();
    };
    stroke(9, glow, 0.07);
    stroke(4, glow, light ? 0.13 : 0.15);
    stroke(1.7, light ? '#1672ee' : '#a9d8ff', (light ? 0.75 : 0.62) * (0.6 + strength * 0.4));

    if (grown < 1) {
      const tip = points[reach];
      if (seen(tip)) {
        this.dot(tip[0], tip[1], 9, 0.3, glow);
        this.dot(tip[0], tip[1], 2.4, 1, light ? '#0a5fe0' : '#fff');
      }
      return;
    }
    // Longer routes take longer to cross, so light moves at one speed everywhere.
    const { span } = line;
    const speed = 0.22 / Math.max(0.5, span);
    const step = 0.26 / Math.max(1, span);
    const count = pin.weight > 0.35 ? 3 : pin.weight > 0.12 ? 2 : 1;
    for (let q = 0; q < count; q++) {
      const u = ((still ? 0.35 : this.clock * speed) + q / count + index * 0.21) % 1;
      const head = u * ARC_STEPS;
      const edge = Math.min(1, u * 9, (1 - u) * 9);
      for (let j = 0; j < 46; j++) {
        const i = head - j * step;
        if (i < 0) break;
        const k = Math.floor(i);
        const a = points[k];
        const b = points[Math.min(ARC_STEPS, k + 1)];
        if (!seen(a)) continue;
        const x = a[0] + (b[0] - a[0]) * (i - k);
        const y = a[1] + (b[1] - a[1]) * (i - k);
        const fade = 1 - j / 46;
        this.dot(x, y, 0.7 + 1.5 * fade, fade * fade * edge * (light ? 0.5 : 0.42), light ? '#0a5fe0' : '#eaf6ff');
        if (j === 0) {
          this.dot(x, y, 7, edge * 0.22, glow);
          this.dot(x, y, 2, edge, light ? '#0a5fe0' : '#fff');
        }
      }
    }
  }

  private drawNode(v: Vec, color: string, r: number, alpha: number, phase: number, light: boolean, still: boolean): Vec {
    const p = this.project(v);
    if (p[2] < 0.02) return p;
    const g = this.ctx!;
    const u = still ? 0.3 : (this.clock * 0.45 + phase) % 1;
    g.globalAlpha = alpha * (1 - u) * 0.6;
    g.strokeStyle = color;
    g.lineWidth = 1.2;
    g.beginPath();
    g.arc(p[0], p[1], r + u * 15, 0, 7);
    g.stroke();
    this.dot(p[0], p[1], r * 2.4, alpha * 0.25, color);
    this.dot(p[0], p[1], r, alpha, light ? color : '#fff');
    return p;
  }
}
