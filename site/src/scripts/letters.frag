#version 300 es
precision highp float;
in vec2 at;
in vec3 tone;
flat in vec3 line;
out vec4 color;

const float ROUND = .34;

void main() {
  vec2 q = abs(at) - vec2(1, .68) + ROUND;
  float edge = length(max(q, 0.)) + min(max(q.x, q.y), 0.) - ROUND;
  float inside = clamp(.5 - edge / max(length(vec2(dFdx(edge), dFdy(edge))), 1e-4), 0., 1.);
  // Alpha is the share of the samples that are drawn, and how much each of them covers. So each is the root of the whole.
  float part = sqrt(inside);
  if (part < .05) discard;
  float flap = at.y / .68 + 1. - (1. - sqrt(at.x * at.x + .008)) * 1.2, px = length(vec2(fwidth(at.y) / .68, fwidth(at.x) * 1.2));
  float drawn = (1. - smoothstep(.055, .055 + px * 1.2, abs(flap))) * clamp(1.5 - px * 3.2, 0., 1.) * smoothstep(-.03, -.12, edge);
  color = vec4(mix(tone, line, drawn), 1) * part;
}
