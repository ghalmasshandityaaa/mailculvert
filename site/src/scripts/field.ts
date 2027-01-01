// The letters behind the page: one canvas, one instanced draw call. The vertex shader places every letter;
// this file only tells it where the words, buttons and margins are, how far the page has moved, and the time.
import type { Fill, Frame, News } from './letters'

const FORMS = ['galaxy', 'culvert', 'sheets', 'lanes', 'pipe', 'mark']
const ALIVE = matchMedia('(prefers-reduced-motion: no-preference)')
const SHEETS = 5
/** Pixels between two places on the axis of the pipe; the shader has the same number. */
const COURSE = 32

/** A place on the page that is known without asking the browser again: `top(scroll)` is its distance to the top of the view. */
type Spot = { x: number; w: number; h: number; top: (scroll: number) => number }
type Act = { form: number; el: HTMLElement; stage: HTMLElement | null; top: number; height: number }

const clamp = (value: number, low: number, high: number) => Math.min(Math.max(value, low), high)
const each = (selector: string, root: ParentNode = document) => [...root.querySelectorAll<HTMLElement>(selector)]

export type Field = { lanes(on: boolean[]): void; follow(el: HTMLElement | null, held?: boolean): void }

type Painter = { fill(fill: Fill): void; draw(frame: Frame): void }

/** In a thread of its own where the browser can do that, or else here. `tell` hears the news and how many frames are done. */
async function painter(canvas: HTMLCanvasElement, tell: (news: News | number) => void): Promise<Painter> {
  const worker = 'transferControlToOffscreen' in canvas ? new Worker(new URL('./letters.worker.ts', import.meta.url), { type: 'module' }) : null
  // Safari 16 has workers without WebGL, and a canvas that was handed over never comes back. So the worker says first if it can draw.
  const able = worker && (await new Promise<boolean>((done) => {
    worker.onmessage = ({ data }: MessageEvent<boolean>) => done(data)
    worker.onerror = () => done(false)
  }))
  if (!able) {
    worker?.terminate()
    // Loaded late, so that browsers with a worker do not download it twice.
    const letters = (await import('./letters')).startLetters(canvas, tell)
    return { fill: letters.fill, draw: (frame) => (letters.draw(frame), tell(1)) }
  }
  worker.onmessage = ({ data }: MessageEvent<News | number>) => tell(data)
  worker.onerror = () => tell('failed')
  const surface = canvas.transferControlToOffscreen()
  worker.postMessage(surface, [surface])
  return { fill: (fill) => worker.postMessage(fill), draw: (frame) => worker.postMessage(frame) }
}

/** `null` when the browser cannot draw the letters. */
export async function startField(canvas: HTMLCanvasElement): Promise<Field | null> {
  const root = document.documentElement
  let begin!: (good: boolean) => void
  const begun = new Promise<boolean>((done) => (begin = done))
  let lost = false
  // Frames that are not drawn yet, and whether one more is wanted after them.
  let [ahead, behind] = [0, false]
  const paper = await painter(canvas, (news) => {
    if (typeof news === 'number') {
      ahead -= news
      if (!lost) canvas.dataset.on = ''
      if (behind || ALIVE.matches) wake()
      return
    }
    lost = news === 'lost' || news === 'failed'
    root.toggleAttribute('data-field', !lost)
    if (lost) delete canvas.dataset.on
    if (news === 'ready' || news === 'failed') begin(news === 'ready')
    else if (news === 'restored') later()
  })

  let acts: Act[] = []
  let quiet: Spot[] = []
  let stops: { form: number; from: number; to: number }[] = []
  let places: Record<'eye' | 'mouth' | 'mark', Spot | undefined> = { eye: undefined, mouth: undefined, mark: undefined }
  let inlets: Spot[] = []
  let ends: { spot: Spot; left: boolean }[] = []
  let course = new Float32Array()
  let header = 0
  let [width, height, narrow, unit, most, total] = [0, 0, false, 15, 0, 0]
  let markLetter = 1
  let taken: boolean[] = Array(12).fill(true)
  let lane = new Float32Array()
  let [time, intro, scene, last, frame] = [20, ALIVE.matches ? 0 : 1, -1, 0, 0]
  let [slow, counted] = [0, 0]
  let ratio = 1
  const pointer = { x: 0, y: 0, strength: 0, toX: 0, toY: 0, to: 0 }
  const letter = { el: null as HTMLElement | null, spot: undefined as Spot | undefined, x: 0, y: 0, size: 0, held: false }
  const colors = { ink: [0, 0, 0], post: [0, 0, 0], paper: [1, 1, 1] }

  /** Every letter prefers the accounts in an order of its own, so switching one moves only the letters that must move. */
  function chosen(id: number) {
    let [best, account] = [-1, -1]
    for (let i = 0; i < taken.length; i++) {
      const wish = Math.abs(Math.sin(id * 12.9898 + i * 78.233) * 43758.5453) % 1
      if (taken[i] && wish > best) [best, account] = [wish, i]
    }
    return account
  }

  function letters(count: number) {
    if (count > most) {
      most = count
      paper.fill([0, 4, Float32Array.from({ length: most * 4 }, Math.random)])
      lane = new Float32Array(most * 3)
      for (let i = 0; i < most; i++) lane.fill(chosen(i), i * 3, i * 3 + 2)[i * 3 + 2] = -9
      paper.fill([2, 3, lane])
    }
    total = count
    // The mark as rows of letters, cut out of the drawing in the header.
    const paths = [...document.querySelectorAll('.brand path')].map((path) => new Path2D(path.getAttribute('d')!))
    const pen = new OffscreenCanvas(1, 1).getContext('2d')!
    const wide = Math.sqrt(370 / (total / SHEETS) / 0.74)
    const points: number[] = []
    for (let y = 4 + wide * 0.35; y < 24; y += wide * 0.74)
      for (let x = 1 + wide * 0.4; x < 33; x += wide) {
        const part = paths.findIndex((path) => pen.isPointInPath(path, x, y))
        if (part >= 0) points.push(x - 17, y - 14, part ? 0 : 1)
      }
    markLetter = wide * 0.84
    const sheet = Math.floor(total / SHEETS)
    paper.fill([1, 3, Float32Array.from({ length: most * 3 }, (_, i) => points[(((Math.floor(i / 3) % sheet) * 3) % points.length) + (i % 3)] ?? 0)])
  }

  function spot(el: HTMLElement): Spot {
    const act = acts.find((other) => other.el.contains(el))
    const root = act ? (act.stage?.contains(el) ? act.stage : act.el) : document.body
    let [x, y] = [0, 0]
    // Offsets and not rectangles: those would hold the animation that runs just now.
    for (let at: HTMLElement | null = el; at && at !== root; at = at.offsetParent as HTMLElement | null) (x += at.offsetLeft), (y += at.offsetTop)
    const { offsetWidth: w, offsetHeight: h } = el
    if (!act) return { x, w, h, top: (scroll) => y - scroll }
    const free = root === act.stage ? act.height - root.offsetHeight : 0
    return { x, w, h, top: (scroll) => y + act.top - scroll + clamp(scroll - act.top, 0, free) }
  }

  function measure() {
    width = canvas.clientWidth
    height = canvas.clientHeight
    narrow = width < 800
    unit = narrow ? 12 : clamp(width / 96, 14, 20)
    ratio = Math.min(devicePixelRatio, slow > 1 ? 1 : 2)
    acts = each('[data-form]').map((el) => {
      const stage = el.querySelector<HTMLElement>('.stage')
      return { el, form: FORMS.indexOf(el.dataset.form!), stage: stage && getComputedStyle(stage).position === 'sticky' ? stage : null, top: el.offsetTop, height: el.offsetHeight }
    })
    quiet = each('main [data-quiet]').map(spot).filter((at) => at.w > 0)
    header = document.querySelector<HTMLElement>('header')!.offsetHeight
    const one = (name: string) => each(`[data-${name}]`).map(spot)[0]
    places = { eye: one('eye'), mouth: one('mouth'), mark: one('mark') }
    inlets = each('[data-inlet]').map(spot)
    ends = each('[data-lane]').map((el) => {
      const place = spot(el)
      return { spot: place, left: place.x + place.w / 2 < width / 2 }
    })

    stops = []
    for (const act of acts) {
      const before = stops.at(-1)
      if (before?.form === act.form) before.to = act.top + act.height - height
      else stops.push({ form: act.form, from: act.top + height * (act.stage ? 0.1 : -0.12), to: act.top + act.height - height * (act.stage ? 1.12 : 0.9) })
    }
    const end = root.scrollHeight - innerHeight
    const { mark } = places
    if (mark && stops.length > 1) {
      stops.at(-1)!.from = Math.min(mark.top(0) + mark.h / 2 - height * 0.5, end - 4)
      stops.at(-2)!.to = stops.at(-1)!.from - height * 0.85
    }

    lay()
    if (letter.el) letter.spot = spot(letter.el)

    const wanted = Math.round((clamp((width * height) / 330, 1500, 5000) * 0.75 ** slow) / SHEETS) * SHEETS
    if (wanted !== total || !most) letters(wanted)
    wake()
  }

  /** Lays the pipe: down the margin beside each block of words, and across where the next block has it on the other side. */
  function lay() {
    const blocks = each('[data-bank]').map((el) => ({ side: el.dataset.bank, place: spot(el) }))
    if (!blocks.length) return
    const radius = unit * 1.75
    const inset = Math.max(blocks[0]!.place.x, radius * 2) + radius + unit * 0.5 // no letter looks out from behind the picture of the dashboard
    const bend = narrow ? 56 : 110
    let [x, end] = [0, 0]
    const line: [number, number][] = []
    for (const { side, place } of blocks) {
      const free = side === 'left' ? place.x : width - place.x - place.w
      // Without room beside the words it runs outside of the screen, and only the crossings are seen.
      const out = free < inset + radius * 2 ? -bend - radius * 2 : inset
      const next = side === 'left' ? out : side === 'right' ? width - out : x
      const top = place.top(0)
      if (!line.length) line.push([next, top - height * 1.6])
      else if (next !== x) {
        const [level, way] = [(end + top) / 2, Math.sign(next - x) * bend]
        const turn = (at: number) => [Math.sin((at / 8) * (Math.PI / 2)), 1 - Math.cos((at / 8) * (Math.PI / 2))] as const
        for (let i = 0; i <= 8; i++) line.push([x + way * turn(i)[1], level - bend + bend * turn(i)[0]])
        for (let i = 0; i <= 8; i++) line.push([next - way + way * turn(i)[0], level + bend * turn(i)[1]])
      }
      ;[x, end] = [next, top + place.h]
    }
    line.push([x, end + height * 1.6])
    const places = [...line[0]!]
    let left = COURSE
    for (let i = 1; i < line.length; i++) {
      const [[fromX, fromY], [toX, toY]] = [line[i - 1]!, line[i]!]
      const long = Math.hypot(toX - fromX, toY - fromY)
      for (; left <= long; left += COURSE) places.push(fromX + ((toX - fromX) * left) / long, fromY + ((toY - fromY) * left) / long)
      left -= long
    }
    course = Float32Array.from(places)
  }

  function paint() {
    const style = getComputedStyle(root)
    for (const [name, token] of [['ink', '--foreground'], ['post', '--post'], ['paper', '--background']] as const) {
      const hex = style.getPropertyValue(token).trim().slice(1)
      const long = hex.length === 3 ? hex.replace(/./g, '$&$&') : hex
      colors[name] = [0, 2, 4].map((at) => parseInt(long.slice(at, at + 2), 16) / 255)
    }
    wake()
  }

  function sceneAt(scroll: number) {
    let now = stops[0]?.form ?? 0
    for (const [i, stop] of stops.entries()) {
      const before = stops[i - 1]
      if (before && scroll > before.to) now = before.form + clamp((scroll - before.to) / (stop.from - before.to), 0, 1) * (stop.form - before.form)
    }
    return now
  }

  function draw(now: number) {
    frame = 0
    const moves = ALIVE.matches
    const step = Math.min((now - last) / 1000, 0.05)
    if (moves && last) watch(now - last)
    last = now
    const scroll = Math.max(scrollY, 0)
    const target = sceneAt(scroll)
    if (scene < 0 || !moves) scene = target
    else scene += (target - scene) * (1 - Math.exp(-step * 11))
    if (Math.abs(target - scene) < 0.0005) scene = target
    if (moves) {
      time += step
      intro = Math.min(intro + step / 2.6, 1)
    }
    const ease = moves ? 1 - Math.exp(-step * 6) : 1
    pointer.x += (pointer.toX - pointer.x) * ease
    pointer.y += (pointer.toY - pointer.y) * ease
    pointer.strength += (pointer.to - pointer.strength) * ease

    const [middleX, middleY] = [width / 2, height / 2]
    const values: Frame['values'] = {}
    const f = (name: string, ...value: number[]) => (values[name] = value)
    const shown = moves ? scene : Math.round(scene)
    f('view', width, height)
    f('camera', narrow ? 950 : Math.max(1250, width * 0.9))
    f('time', time)
    f('intro', 1 - (1 - intro) ** 4)
    f('scene', shown)
    f('still', moves ? 1 : clamp(Math.abs(scene - Math.floor(scene) - 0.5) * 6 - 0.6, 0, 1))
    f('total', total)
    f('unit', unit)
    f('markLetter', markLetter)
    f('pointer', pointer.x - middleX, pointer.y - middleY, pointer.strength)

    const { eye, mouth, mark } = places
    if (eye) f('eye', eye.x + eye.w / 2 - middleX, eye.top(scroll) + eye.h / 2 - middleY, Math.max(eye.w * 0.77, eye.h * 0.7), eye.h * 0.76)
    if (mouth) {
      f('mouth', mouth.x + mouth.w / 2 - middleX, mouth.top(scroll) + mouth.h / 2 - middleY, Math.min(mouth.w, mouth.h) / 2, narrow ? 1 : 0)
      const act = acts[1]!
      f('hold', clamp((scroll - act.top + height * 0.5) / act.height, 0, 1))
      f('inlet', ...inlets.flatMap((at) => [at.x + at.w + 14 - middleX, at.top(scroll) + at.h / 2 - middleY, unit * (narrow ? 1.1 : 1.8)]))
    }
    const [pitchX, pitchY] = [unit * 3, unit * 2.2]
    f('lattice', Math.ceil(width / pitchX / 2) * 2 + 1, Math.ceil(height / pitchY / 2) * 2 + 1, pitchX, pitchY)
    const [sheets, lanes] = [acts.find((act) => act.form === 2), acts.find((act) => act.form === 3)]
    const topOf = (act: Act) => act.top - scroll + (act.stage ? clamp(scroll - act.top, 0, act.height - act.stage.offsetHeight) : 0)
    if (sheets) f('latticeTop', topOf(sheets))
    if (lanes && ends.length) {
      const tops = ends.map(({ spot }) => spot.top(scroll) + spot.h / 2 - middleY)
      f('ends', ...ends.flatMap(({ spot, left }, i) => [(left ? spot.x + spot.w + 5 : spot.x - 5) - middleX, tops[i]!]))
      const bottom = topOf(lanes) + (lanes.stage?.offsetHeight ?? lanes.height) - middleY
      f('hub', 0, bottom + 40, (Math.min(...tops) + Math.max(...tops)) / 2, Math.min((narrow ? 200 : 900) / total, 1))
    }
    if (course.length) {
      let from = 0
      while (from < course.length - 192 && course[from + 3]! < scroll - 60) from += 2
      f('course', ...course.subarray(from, from + 192).map((at, i) => (i % 2 ? at - scroll - middleY : at - middleX)))
      f('courseFrom', (from / 2) * COURSE)
    }
    f('headroom', header - middleY)
    if (mark) f('mark', mark.x + mark.w / 2 - middleX, mark.top(scroll) + mark.h / 2 - middleY, mark.w / 34, Math.sin(time * 0.35) * 0.32 + (pointer.x / width - 0.5) * pointer.strength * 0.5)

    if (letter.spot) {
      const to = letter.spot.top(scroll) + scroll + letter.spot.h / 2
      const soft = moves && letter.size ? 1 - Math.exp(-step * 7) : 1
      letter.x += (letter.spot.x + letter.spot.w / 2 - letter.x) * soft
      letter.y += (to - letter.y) * soft
      letter.size = narrow ? 30 : 46
      f('followed', letter.x - middleX, letter.y - scroll - middleY, letter.size, letter.held && moves ? Math.sin(time * 2.2) * 0.16 : 0)
    }

    const words = quiet.map((at) => [at.x + at.w / 2 - middleX, at.top(scroll) + at.h / 2 - middleY, at.w / 2, at.h / 2] as const)
    const near = words.filter(([, y, , half]) => Math.abs(y) < middleY + half + 120).slice(0, 14)
    if (near.length) f('quiet', ...near.flat())
    f('quietCount', near.length)
    for (const name of ['ink', 'post', 'paper'] as const) f(name, ...colors[name])

    ahead++
    paper.draw({ width: Math.round(width * ratio), height: Math.round(height * ratio), total, values })
    if (moves) wake()
  }

  /** Fewer letters when the machine cannot keep up: 40 frames decide. */
  function watch(took: number) {
    if (took > 250) return
    counted += took
    if (++watched < 40) return
    const slower = counted / watched > 24
    ;[watched, counted] = [0, 0]
    if (slower && slow < 5) {
      slow++
      measure()
    }
  }
  let watched = 0

  let due = 0
  function later() {
    clearTimeout(due)
    due = window.setTimeout(measure, 50)
  }

  function wake() {
    behind = ahead > 1
    if (!frame && !document.hidden && !lost && !behind) frame = requestAnimationFrame(draw)
  }

  if (!(await begun)) return null
  paint()
  measure()

  new ResizeObserver(later).observe(document.body)
  document.fonts.ready.then(later)
  addEventListener('resize', later)
  addEventListener('scroll', wake, { passive: true })
  document.addEventListener('visibilitychange', () => {
    last = 0
    wake()
  })
  ALIVE.addEventListener('change', () => {
    intro = 1
    wake()
  })
  new MutationObserver(paint).observe(root, { attributeFilter: ['data-theme'] })
  if (matchMedia('(hover: hover)').matches) {
    addEventListener('pointermove', (event) => {
      if (!ALIVE.matches) return
      ;[pointer.toX, pointer.toY, pointer.to] = [event.clientX, event.clientY, 1]
    }, { passive: true })
    root.addEventListener('pointerleave', () => (pointer.to = 0))
  }

  return {
    lanes(on) {
      taken = on
      for (let i = 0; i < most; i++) {
        const [at, to] = [i * 3, chosen(i)]
        if (lane[at + 1] === to) continue
        lane.set([lane[at + 1]!, to, ALIVE.matches ? time : -9], at)
      }
      paper.fill([2, 3, lane])
      wake()
    },
    follow(el, held = false) {
      letter.el = el
      letter.held = held
      letter.spot = el ? spot(el) : undefined
      wake()
    },
  }
}
