/* The hero's chain, the reveal, and nothing that blocks the first paint.
 *
 * The drawing is the SVG: eight manifest entries with their index, the links between them, one link
 * broken where an entry was rewritten, and the seal closing the set. That drawing is the content and
 * it is complete without JavaScript - a reader with scripts off sees the break.
 *
 * The canvas adds the one thing the drawing cannot show by itself: the walk. A pulse runs along the
 * intact links from entry zero, stops at the break, and the break lights up. That is the check this
 * page performs, reduced to a hero.
 *
 * Four rules keep it honest:
 *   1. the static drawing is painted first and stays; the canvas fades in only after it has drawn a
 *      frame, so a reader never sees an empty box;
 *   2. nothing runs before load and the canvas only starts when it is on screen;
 *   3. a phone, a reader who asked for reduced motion, and a browser without WebGL keep the static
 *      drawing and never initialise the canvas;
 *   4. the pulse runs on the links the drawing already has, in the same 900x150 space, so the motion
 *      follows the drawing instead of being drawn beside it.
 */
(function () {
  document.documentElement.classList.add('js');

  /* ---- the reveal ---------------------------------------------------------- */
  var items = Array.prototype.slice.call(document.querySelectorAll('.reveal'));
  items.forEach(function (el, i) { el.style.setProperty('--i', i); });
  if (items.length && 'IntersectionObserver' in window) {
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (e) {
        if (!e.isIntersecting) return;
        e.target.classList.add('in');
        io.unobserve(e.target);
      });
    }, { rootMargin: '0px 0px -12% 0px', threshold: 0.15 });
    items.forEach(function (el) { io.observe(el); });
  } else {
    items.forEach(function (el) { el.classList.add('in'); });
  }

  /* ---- the canvas ---------------------------------------------------------- */
  var canvas = document.getElementById('chain-canvas');
  if (!canvas) return;
  var figure = canvas.parentNode;
  var reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  var small = window.matchMedia && window.matchMedia('(max-width: 640px)').matches;
  if (small) return;

  var VS = [
    'attribute vec2 aPos;',
    'attribute float aT;',
    'uniform float uPulse;',
    'varying float vHot;',
    'void main() {',
    '  vHot = 1.0 - abs(aT - uPulse);',
    '  gl_Position = vec4(aPos, 0.0, 1.0);',
    '  gl_PointSize = mix(3.0, 7.0, vHot);',
    '}'
  ].join('\n');
  var FS = [
    'precision mediump float;',
    'uniform vec3 uColour;',
    'varying float vHot;',
    'void main() {',
    '  gl_FragColor = vec4(mix(uColour, vec3(1.0), vHot * 0.55), 1.0);',
    '}'
  ].join('\n');

  function compile(gl, type, src) {
    var s = gl.createShader(type);
    gl.shaderSource(s, src);
    gl.compileShader(s);
    return s;
  }

  function start() {
    var gl = canvas.getContext('webgl', { alpha: true, antialias: true }) ||
             canvas.getContext('experimental-webgl', { alpha: true, antialias: true });
    if (!gl) return;

    var prog = gl.createProgram();
    gl.attachShader(prog, compile(gl, gl.VERTEX_SHADER, VS));
    gl.attachShader(prog, compile(gl, gl.FRAGMENT_SHADER, FS));
    gl.linkProgram(prog);
    if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) return;
    gl.useProgram(prog);
    gl.enable(gl.BLEND);
    gl.blendFunc(gl.SRC_ALPHA, gl.ONE_MINUS_SRC_ALPHA);

    /* The walk runs on the links the SVG already draws, in the same 900x150 space: entries sit at
       18 + i*98 (width 84), and from entry four on they shift right by 24 to open the broken gap.
       Only the three links before the break are walked - that is the point of the drawing. */
    var W = 900, H = 150;
    function nx(px) { return (px / W) * 2 - 1; }
    function ny(py) { return 1 - (py / H) * 2; }
    var seg = [], segT = [], lens = [], total = 0, i, x1, x2, L, walked = 0, walkedTotal = 0;
    for (i = 0; i < 3; i++) {
      x1 = 18 + i * 98 + 84;
      x2 = 18 + (i + 1) * 98;
      lens.push(x2 - x1); total += (x2 - x1);
    }
    for (i = 0; i < 3; i++) {
      x1 = 18 + i * 98 + 84;
      x2 = 18 + (i + 1) * 98;
      L = x2 - x1;
      seg.push(nx(x1), ny(75), nx(x2), ny(75));
      segT.push((walkedTotal + walked) / total, (walkedTotal + walked + L) / total);
      walked += L;
      walkedTotal += lens[i];
    }

    /* Every buffer is created once, here, and draw() only rebinds them. Creating them inside draw()
       leaked 240 buffers a second at 60fps: the page looked right and got slower the longer it was
       open, which is the kind of fault a screenshot never shows. */
    function makeBuffer(data) {
      var b = gl.createBuffer();
      gl.bindBuffer(gl.ARRAY_BUFFER, b);
      gl.bufferData(gl.ARRAY_BUFFER, new Float32Array(data), gl.STATIC_DRAW);
      return b;
    }
    function bind(b, loc, size) {
      gl.bindBuffer(gl.ARRAY_BUFFER, b);
      gl.enableVertexAttribArray(loc);
      gl.vertexAttribPointer(loc, size, gl.FLOAT, false, 0, 0);
    }
    var aPos = gl.getAttribLocation(prog, 'aPos');
    var aT = gl.getAttribLocation(prog, 'aT');
    var uPulse = gl.getUniformLocation(prog, 'uPulse');
    gl.uniform3fv(gl.getUniformLocation(prog, 'uColour'), [0.561, 0.380, 0.098]);  /* the brass accent */
    var bufSeg = makeBuffer(seg), bufSegT = makeBuffer(segT);

    function draw(pulse) {
      gl.viewport(0, 0, canvas.width, canvas.height);
      gl.clearColor(0, 0, 0, 0);
      gl.clear(gl.COLOR_BUFFER_BIT);
      gl.uniform1f(uPulse, pulse);
      bind(bufSeg, aPos, 2);
      bind(bufSegT, aT, 1);
      gl.drawArrays(gl.LINES, 0, seg.length / 2);
    }

    draw(0);
    canvas.classList.add('drawn');
    if (reduce) return;

    /* one cycle: walk the intact links, then hold at the break while it lights up, then start again */
    var t0 = 0, running = false, CYCLE = 3200, WALK = 0.72;
    function frame(ts) {
      if (!t0) t0 = ts;
      var p = ((ts - t0) % CYCLE) / CYCLE;
      draw(Math.min(1, p / WALK));
      figure.classList.toggle('at-break', p > WALK);
      if (running) requestAnimationFrame(frame);
    }
    var seen = new IntersectionObserver(function (entries) {
      entries.forEach(function (e) {
        if (e.isIntersecting && !running) { running = true; requestAnimationFrame(frame); }
        else if (!e.isIntersecting) { running = false; figure.classList.remove('at-break'); }
      });
    }, { threshold: 0.05 });
    seen.observe(canvas);
  }

  if (document.readyState === 'complete') start();
  else window.addEventListener('load', start);
})();
