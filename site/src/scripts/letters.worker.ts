import { type Fill, type Frame, startLetters } from './letters'

let letters: ReturnType<typeof startLetters>
let [waiting, next]: [number, Frame | null] = [0, null]

postMessage(!!new OffscreenCanvas(1, 1).getContext('webgl2'))

addEventListener('message', ({ data }: MessageEvent<OffscreenCanvas | Fill | Frame>) => {
  if (data instanceof OffscreenCanvas) letters = startLetters(data, (news) => postMessage(news))
  else if (Array.isArray(data)) letters.fill(data)
  else {
    // Only the latest one is drawn. The page hears how many are done, and does not run ahead.
    next = data
    if (waiting++) return
    requestAnimationFrame(() => {
      letters.draw(next!)
      postMessage(waiting)
      waiting = 0
    })
  }
})
