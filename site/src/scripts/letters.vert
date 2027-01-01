#version 300 es
// Every letter is one instance. Its place is computed here from its seed, the time and two formations.
// Lengths are CSS pixels, the origin is the middle of the viewport, y points down and z to the reader.
precision highp float;

layout(location = 0) in vec4 seed;
layout(location = 1) in vec3 markPlace; // x, y and whether that part of the mark is green
layout(location = 2) in vec3 lane;      // from, to, and when it changed

uniform vec2 view;
uniform float camera, time, intro, scene, still, total, unit, hold, markLetter;
uniform vec4 eye;        // hero: middle and half size of the empty eye
uniform vec4 mouth;      // culvert: middle, radius, 1 when it runs downwards
uniform vec3 inlet[3];   // culvert: where the streams begin
uniform vec4 lattice;    // columns, rows, pitch
uniform float latticeTop;
uniform vec4 hub;        // lanes: x, y of the start, y of the waiting place, share of letters that is shown
uniform vec2 ends[12];
uniform vec2 course[96]; // pipe beside the words: places on its axis, all COURSE apart
uniform float courseFrom; // how far along the pipe the first of them lies
uniform float headroom;  // y of the lower edge of the header while it lets the letters through
uniform vec4 mark;       // x, y, scale, turn
uniform vec4 quiet[14];  // words that letters keep away from: middle and half size
uniform int quietCount;
uniform vec4 followed;   // x, y, size, turn
uniform vec3 pointer;    // x, y, strength
uniform vec3 ink, post, paper;

out vec2 at;             // in halves of the width, so the edge is at 1 and at .68
out vec3 tone;
flat out vec3 line;

const float TAU = 6.2831853, COURSE = 32.;

struct Pose { vec3 p, right, up; float size, post, fade; };

float rnd(float k) { return fract(sin(seed.x * 91.7 + seed.y * 47.3 + k * 12.9898) * 43758.5453); }
vec3 turn(vec3 v, vec3 axis, float a) {
  return v * cos(a) + cross(axis, v) * sin(a) + axis * dot(axis, v) * (1. - cos(a));
}
vec3 anyAxis() { return normalize(vec3(rnd(1.), rnd(2.), rnd(3.)) - .5 + 1e-4); }
// Perspective shrinks towards the middle of the screen. This keeps the vanishing point of a formation at its own middle.
vec3 around(vec2 middle, vec3 p) { return vec3(p.xy + middle * (camera - p.z) / camera, p.z); }

float narrowShare() { return clamp(1200. / total, .1, .8); }

Pose galaxy() {
  Pose o;
  // How far the disk is tilted follows from the eye, which must be as high on the screen as the words need it.
  float edge = eye.z * .9, near = camera / (camera - edge), away = camera / (camera + edge);
  float flat_ = clamp(eye.w / eye.z * 2. / (near + away), .15, .86), depth = sqrt(1. - flat_ * flat_);
  bool rim = seed.x < .24; // a ring close around the eye, the others lie in three arms
  float reach = rim ? pow(seed.y, 1.4) * .7 : pow(seed.y, 1.2) * 2.6;
  reach *= clamp(view.x / eye.z / 2.4, .5, 1.); // on a narrow screen the arms would lie beside it
  float r = 1. + reach + (1. - intro) * (1. + seed.z * 2.5);
  float spread = seed.z + seed.w - 1.;
  spread = rim ? spread * TAU : sign(spread) * spread * spread * 1.5;
  float a = floor(rnd(19.) * 3.) * TAU / 3. + log(r) * 2.6 + spread + time * .035 + (1. - intro) * 1.4;
  a += .28 * cos(a); // the near side covers more of the screen, so it gets more letters
  vec2 d = vec2(cos(a), sin(a)) * r * eye.z;
  float lift = (rnd(4.) + rnd(5.) - 1.) * unit * (1.5 + 7. * reach);
  vec3 p = vec3(d.x, d.y * flat_ + lift, d.y * depth);
  p.y -= eye.z * flat_ * .5 * (near - away);
  float roll = -.17;
  p.xy = mat2(cos(roll), sin(roll), -sin(roll), cos(roll)) * p.xy;
  float limit = camera * .66;
  o.size = mix(.55, 1.45, pow(rnd(6.), 2.)) * (1. - smoothstep(limit * .8, limit, p.z));
  p.z = min(p.z, limit);
  o.p = around(eye.xy, p);
  float a1 = (rnd(7.) - .5) * 1.9 + sin(time * .21 + seed.x * 40.) * .35;
  float a2 = (rnd(8.) - .5) * 1.7 + cos(time * .17 + seed.y * 40.) * .35;
  o.right = turn(turn(vec3(1, 0, 0), vec3(0, 1, 0), a1), vec3(0, 0, 1), a2);
  o.up = turn(turn(vec3(0, 1, 0), vec3(1, 0, 0), a2 * .9 + .3), vec3(0, 0, 1), a2);
  o.fade = clamp(-p.z / (eye.z * 3.2), 0., .78) + (1. - rnd(9.)) * .12;
  return o;
}

// A pipe that only its letters draw. They slide along the wall, and three streams run into its mouth.
Pose culvert() {
  Pose o;
  float id = float(gl_InstanceID), down = mouth.w, radius = mouth.z;
  float yaw = mix(1.02, .8, hold);
  vec3 axis = normalize(mix(vec3(cos(yaw), .1, -sin(yaw)), vec3(.2, .62, -.76), down));
  vec3 side = normalize(cross(axis, vec3(0, 1, 0)));
  vec3 top = cross(side, axis);
  float per = 44., place = floor(id / 5.) * 3. + mod(id, 5.);
  if (mod(id, 5.) < 3.) {
    float rows = floor(total * .6 / per), col = mod(place, per), row = floor(place / per);
    float u = fract((row + mod(col, 2.) * .5) / rows + time * .012);
    float a = col / per * TAU + time * .02 + u * .9;
    vec3 rim = side * cos(a) + top * sin(a);
    o.p = axis * u * radius * 8. + rim * radius;
    o.right = axis;
    o.up = cross(rim, axis);
    o.size = smoothstep(0., .008, u) * radius * TAU / per / unit * .8;
    // The inside lies in the shade of the wall.
    o.fade = clamp(u * 1.1, 0., .86);
  } else {
    float e = fract(seed.y + time * .045);
    int k = gl_InstanceID % 3;
    vec2 j = vec2(rnd(11.) + rnd(12.) - 1., rnd(13.) + rnd(14.) - 1.) * inlet[k].z;
    vec3 deep = axis * radius * (1.2 + 1.6 * rnd(9.)) + (side * (rnd(11.) - .5) + top * (rnd(13.) - .5)) * radius * .9;
    vec3 p0 = vec3(inlet[k].xy - mouth.xy + j * vec2(.3, 1.), 0.);
    vec3 p1 = p0 + mix(vec3(radius * 1.3, 0, 0), vec3(radius * .9, radius * .7, 0), down);
    vec3 p2 = -axis * radius * 1.5 + vec3(j * .8, 0.);
    float n = 1. - e;
    o.p = n*n*n*p0 + 3.*n*n*e*p1 + 3.*n*e*e*p2 + e*e*e*deep;
    o.right = normalize(3.*n*n*(p1-p0) + 6.*n*e*(p2-p1) + 3.*e*e*(deep-p2));
    float w = (rnd(15.) - .5) * 1.4 + sin(time * .6 + seed.x * 30.) * .3;
    o.up = normalize(cross(vec3(sin(w), .15, 1), o.right));
    o.size = step(seed.w, narrowShare()) * smoothstep(0., .08, e) * (1. - smoothstep(.86, 1., e)) * mix(.7, 1.25, rnd(6.));
    o.fade = .12 * rnd(9.);
  }
  o.p = around(mouth.xy, o.p);
  return o;
}

// Rows and columns, each letter in its own place. Those that find none are not shown.
Pose sheets() {
  Pose o;
  float id = float(gl_InstanceID), front = lattice.x * lattice.y;
  float cell = mod(id, front), sheet = floor(id / front);
  vec2 c = vec2(mod(cell, lattice.x), floor(cell / lattice.x));
  vec2 p = (c - (lattice.xy - 1.) * .5) * lattice.zw;
  o.p = vec3(p + vec2(0, latticeTop), 0);
  o.right = vec3(1, 0, 0);
  o.up = vec3(0, 1, 0);
  o.size = step(sheet, .5) * lattice.z * .56 / unit;
  o.fade = 0.;
  // Now and then one more letter arrives and takes its place.
  float now = fract(time / 80. + seed.w) * 80.;
  if (sheet < .5 && now < 3.) {
    float e = 1. - pow(1. - min(now / 1.4, 1.), 4.);
    o.p.z += (1. - e) * 420.;
    o.p.xy += (1. - e) * vec2(-60, -120);
    o.right = turn(o.right, vec3(0, 0, 1), (1. - e) * .7);
    o.up = turn(o.up, vec3(0, 0, 1), (1. - e) * .7);
    o.size *= smoothstep(0., .25, now);
    o.post = 1. - smoothstep(1.8, 3., now);
  }
  return o;
}

vec2 along(float which, float e, vec2 j) {
  if (which < 0.) { // no account is left: wait
    float a = seed.x * TAU + time * (.25 + .2 * seed.z), r = sqrt(seed.z) * unit * 6.5;
    vec2 rest = vec2(hub.x, hub.z) + vec2(cos(a), sin(a)) * r;
    return mix(vec2(hub.x + j.x, hub.y), rest, smoothstep(0., .4, e));
  }
  vec2 end = ends[int(which)];
  float n = 1. - e, dir = sign(end.x - hub.x);
  vec2 p0 = vec2(hub.x, hub.y) + j, p1 = vec2(hub.x, mix(hub.y, end.y, .9)) + j * .8;
  vec2 p2 = vec2(mix(hub.x, end.x, .3), end.y) + j * .7, p3 = end + vec2(0, j.y * .35);
  return n*n*n*p0 + 3.*n*n*e*p1 + 3.*n*e*e*p2 + e*e*e*p3;
}

Pose lanes() {
  Pose o;
  float e = fract(float(gl_InstanceID) * .618034 + time * .055);
  vec2 j = vec2(rnd(11.) + rnd(12.) - 1., rnd(13.) + rnd(14.) - 1.) * unit * 1.25;
  float change = smoothstep(0., 1., (time - lane.z - seed.z * .5) / .9);
  vec2 p = mix(along(lane.x, e, j), along(lane.y, e, j), change);
  vec2 q = mix(along(lane.x, e + .01, j), along(lane.y, e + .01, j), change);
  float which = change > .5 ? lane.y : lane.x;
  vec2 v = normalize(q - p + 1e-4);
  if (which < 0. && e > .3) v = vec2(1, 0);
  if (v.x < 0.) v = -v; // no letter hangs upside down
  o.p = vec3(p, seed.w * 40.); // a depth of its own, so that two letters never cut each other
  float w = sin(time * .8 + seed.w * 40.) * .5;
  o.right = turn(vec3(v, 0), vec3(0, 0, 1), w * .25);
  o.up = normalize(cross(vec3(0, sin(w), cos(w)), o.right));
  o.size = 1.1 * step(float(gl_InstanceID), hub.w * total) * smoothstep(0., .05, e) * (1. - (which < 0. ? 0. : smoothstep(.97, 1., e)));
  o.post = change > 0. && change < 1. ? 1. : 0.;
  return o;
}

// The pipe seen from the side: it runs down the margin and crosses the page where nothing is written.
Pose pipe() {
  Pose o;
  const float per = 10.;
  float id = float(gl_InstanceID), radius = unit * 1.75;
  float span = min(95. * COURSE, view.x + view.y * 1.15 + 100.), pitch = max(unit * .98, span * per / total);
  float rows = floor(span / pitch), row = floor(id / per), col = mod(id, per);
  float s = mod(row * pitch + time * 9. - courseFrom, rows * pitch) / COURSE;
  int i = int(s);
  vec2 a = course[i], b = course[min(i + 1, 95)];
  vec2 way = normalize(b - a + vec2(0, 1e-4));
  vec3 along = vec3(way, 0), across = vec3(way.y, -way.x, 0);
  float turned = (col + mod(row, 2.) * .5) / per * TAU;
  vec3 face = across * cos(turned) + vec3(0, 0, sin(turned));
  o.p = around(mix(a, b, fract(s)), face * radius);
  o.right = across * sin(turned) - vec3(0, 0, cos(turned));
  o.up = along;
  o.size = step(row, rows - 1.) * .92;
  o.fade = sin(turned) < 0. ? .8 : 0.;
  return o;
}

Pose gathered() {
  Pose o;
  float a = mark.w;
  float sheet = floor(float(gl_InstanceID) / (total / 5.));
  vec3 p = vec3(markPlace.xy * mark.z, -sheet * unit * 1.5);
  o.p = around(mark.xy, turn(p, vec3(0, 1, 0), a));
  o.right = turn(vec3(1, 0, 0), vec3(0, 1, 0), a);
  o.up = vec3(0, 1, 0);
  o.size = markLetter * mark.z / unit;
  o.fade = min(sheet * .13, .7);
  o.post = markPlace.z;
  return o;
}

Pose formation(int which) {
  Pose o;
  if (which == 0) o = galaxy();
  else if (which == 1) o = culvert();
  else if (which == 2) o = sheets();
  else if (which == 3) o = lanes();
  else if (which == 4) o = pipe();
  else o = gathered();
  return o;
}

void main() {
  int from = min(int(scene), 4);
  float share = scene - float(from);
  Pose a = formation(from), o = a;
  float own = step(rnd(20.), 1. / 12.); // one in twelve is green
  float free = from == 2 ? 0. : 1.;
  float colored = from == 5 ? a.post : max(own, a.post);
  if (share > 0.) {
    Pose b = formation(from + 1);
    // How late a letter leaves, so that they stream and do not morph.
    float late = seed.z;
    if (from == 0) late = seed.y * .7 + seed.z * .3;
    if (from == 1) late = mod(float(gl_InstanceID), lattice.x * lattice.y) / (lattice.x * lattice.y) * .85 + seed.z * .15;
    if (from == 2) late = (1. - fract(float(gl_InstanceID) / (lattice.x * lattice.y))) * .7 + seed.z * .3;
    if (from == 4) late = clamp(.5 - markPlace.y / 26., 0., 1.) * .6 + seed.z * .4;
    float p = smoothstep(0., 1., clamp(share * 2.1 - late * 1.1, 0., 1.));
    float arc = sin(p * 3.14159);
    vec3 way = b.p - a.p;
    o.p = mix(a.p, b.p, p) + arc * (vec3(-way.y, way.x, 0.) * (rnd(16.) * .34 - .08) + vec3(0, 0, camera * .22 * (rnd(17.) - .35)));
    vec3 axis = anyAxis();
    float tumble = arc * (rnd(18.) - .5) * 5.;
    o.right = turn(mix(a.right, b.right, p) + vec3(1e-3, 0, 0), axis, tumble);
    o.up = turn(mix(a.up, b.up, p) + vec3(0, 1e-3, 0), axis, tumble);
    // A letter that is shown in neither formation still takes part in the way between them.
    o.size = max(mix(a.size, b.size, p), 0.) + arc * .12 * step(.5, seed.w);
    o.fade = mix(a.fade, b.fade, p);
    float next = from == 4 ? b.post : max(own, b.post);
    colored = mix(colored, next, p);
    // Only at rest does the lattice cut its letters out instead of bending around the words.
    free = from == 1 ? 1. - smoothstep(.93, 1., p) : from == 2 ? smoothstep(0., .07, p) : 1.;
  }
  o.size *= still;
  o.right = normalize(o.right);
  o.up = normalize(o.up - o.right * dot(o.up, o.right));

  float alone = 0.;
  if (gl_InstanceID == 0 && followed.z > 0.) {
    float n = alone = clamp(1. - abs(scene - 4.) * 3., 0., 1.);
    o.p = mix(o.p, vec3(followed.xy, 0.), n);
    o.right = normalize(mix(o.right, vec3(cos(followed.w), sin(followed.w), 0), n));
    o.up = normalize(mix(o.up, vec3(-sin(followed.w), cos(followed.w), 0), n));
    o.size = mix(o.size, followed.z / unit, n);
    o.fade *= 1. - n;
    colored = 1.;
  }

  float w = (camera - o.p.z) / camera;
  vec2 screen = o.p.xy / w;
  float room = o.size * unit / w * .62;
  for (int i = 0; i < quietCount && alone < .5; i++) {
    vec2 d = screen - quiet[i].xy;
    float round_ = min(34., min(quiet[i].z, quiet[i].w));
    vec2 q = abs(d) - quiet[i].zw + round_;
    float s = length(max(q, 0.)) + min(max(q.x, q.y), 0.) - round_;
    vec2 out_ = normalize((q.x > q.y ? vec2(max(q.x, 0.) + .01, max(q.y, 0.)) : vec2(max(q.x, 0.), max(q.y, 0.) + .01)) * sign(d + 1e-3));
    float keep = room + 12.;
    float k = 38.;
    float target = keep + k * log(1. + exp(clamp((s - keep) / k, -20., 20.)));
    screen += out_ * (target - s) * free * step(s, keep + 160.);
    float hidden = mix(step(room + 6., s), smoothstep(-44., -8., s), free);
    o.size *= hidden;
  }
  for (int i = 0; i < quietCount && alone < .5; i++) { // pushed out of one text and into another
    vec2 d = abs(screen - quiet[i].xy) - quiet[i].zw - room;
    o.size *= mix(1., smoothstep(-4., 6., max(d.x, d.y)), free);
  }
  vec2 off = screen - pointer.xy;
  float near = exp(-dot(off, off) / 22000.) * pointer.z;
  screen += normalize(off + 1e-3) * near * 34. * (from == 2 && share == 0. ? .25 : 1.);
  o.p.xy = screen * w;
  // Behind the header only a trace of the letters is left.
  o.fade = mix(o.fade, .93, (1. - smoothstep(headroom - 6., headroom + 120., screen.y)) * (1. - clamp(scene * 2., 0., 1.)));

  float reach = o.size * unit * .5;
  // A pixel more on each side, where the rounded edge fades.
  at = (vec2(gl_VertexID & 1, gl_VertexID >> 1) * 2. - 1.) * (vec2(1, .68) + w / max(reach, .1));
  vec3 p = o.p + (o.right * at.x + o.up * at.y) * reach;
  float depth = (camera - p.z) / camera;
  vec3 face = cross(o.right, o.up);
  float light = abs(dot(face, normalize(vec3(-.25, -.45, 1))));
  vec3 base = mix(ink, post, clamp(colored, 0., 1.));
  float fog = clamp(o.fade + (1. - light) * .3, 0., .94);
  tone = mix(base, paper, fog);
  line = mix(mix(paper, vec3(.047, .102, .031), clamp(colored, 0., 1.)), base, fog * .5); // white lines cannot be seen on neon
  gl_Position = vec4(p.x / view.x * 2., -p.y / view.y * 2., clamp(-p.z / 9000., -.95, .95) * depth, depth);
  if (o.size < .02 || depth < .1) gl_Position = vec4(2, 2, 2, 1);
}
