// Draws the letters with WebGL. It knows nothing of the page, so that it can work in a thread of its own:
// making a context and compiling a shader can stop a thread for a quarter of a second.
import fragment from './letters.frag?raw'
import vertex from './letters.vert?raw'

export type Frame = { width: number; height: number; total: number; values: Record<string, number[]> }
/** What an instance attribute holds: its index, the numbers for each letter, and the data. */
export type Fill = [index: number, size: number, data: Float32Array<ArrayBuffer>]
export type News = 'ready' | 'failed' | 'lost' | 'restored'

const pause = () => new Promise((done) => setTimeout(done, 16))

export function startLetters(canvas: HTMLCanvasElement | OffscreenCanvas, tell: (news: News) => void) {
  const gl = canvas.getContext('webgl2', { antialias: true, powerPreference: 'high-performance' }) as WebGL2RenderingContext | null
  const fills: Fill[] = []
  let buffers: WebGLBuffer[] = []
  let places: Record<string, [place: WebGLUniformLocation, type: number]> | null = null

  function upload([index, size, data]: Fill) {
    gl!.bindBuffer(gl!.ARRAY_BUFFER, (buffers[index] ??= gl!.createBuffer()))
    gl!.bufferData(gl!.ARRAY_BUFFER, data, gl!.STATIC_DRAW)
    gl!.enableVertexAttribArray(index)
    gl!.vertexAttribPointer(index, size, gl!.FLOAT, false, 0, 0)
    gl!.vertexAttribDivisor(index, 1)
  }

  async function prepare(good: News) {
    if (!gl) return tell('failed')
    const program = gl.createProgram()
    for (const [kind, source] of [[gl.VERTEX_SHADER, vertex], [gl.FRAGMENT_SHADER, fragment]] as const) {
      const shader = gl.createShader(kind)!
      gl.shaderSource(shader, source)
      gl.compileShader(shader)
      gl.attachShader(program, shader)
    }
    gl.linkProgram(program)
    // Asking for the result earlier would stop the thread until the shader is compiled.
    const parallel = gl.getExtension('KHR_parallel_shader_compile')
    do await pause()
    while (parallel && !gl.isContextLost() && !gl.getProgramParameter(program, parallel.COMPLETION_STATUS_KHR))
    if (!gl.getProgramParameter(program, gl.LINK_STATUS)) return gl.isContextLost() || tell('failed')
    gl.useProgram(program)
    gl.enable(gl.DEPTH_TEST)
    gl.enable(gl.SAMPLE_ALPHA_TO_COVERAGE)
    gl.enable(gl.BLEND)
    gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA)
    places = {}
    for (let i = gl.getProgramParameter(program, gl.ACTIVE_UNIFORMS) - 1; i >= 0; i--) {
      const { name, type } = gl.getActiveUniform(program, i)!
      places[name.replace('[0]', '')] = [gl.getUniformLocation(program, name)!, type]
    }
    buffers = []
    fills.forEach(upload)
    tell(good)
  }

  canvas.addEventListener('webglcontextlost', (event) => {
    event.preventDefault()
    places = null
    tell('lost')
  })
  canvas.addEventListener('webglcontextrestored', () => prepare('restored'))
  prepare('ready')

  return {
    fill(fill: Fill) {
      fills[fill[0]] = fill
      if (places) upload(fill)
    },
    draw({ width, height, total, values }: Frame) {
      if (!gl || !places) return
      if (canvas.width !== width || canvas.height !== height) {
        canvas.width = width
        canvas.height = height
      }
      gl.viewport(0, 0, width, height)
      for (const [name, value] of Object.entries(values)) {
        const [place, type] = places[name] ?? []
        if (!place) continue
        if (type === gl.INT) gl.uniform1iv(place, value)
        else if (type === gl.FLOAT) gl.uniform1fv(place, value)
        else if (type === gl.FLOAT_VEC2) gl.uniform2fv(place, value)
        else if (type === gl.FLOAT_VEC3) gl.uniform3fv(place, value)
        else gl.uniform4fv(place, value)
      }
      gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT)
      gl.drawArraysInstanced(gl.TRIANGLE_STRIP, 0, 4, total)
    },
  }
}
