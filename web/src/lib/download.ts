/** Saves an answer of the API as a file. A plain link could not ask for the password first. */
export const saveJson = (name: string, value: unknown) => saveFile(name, new Blob([JSON.stringify(value, null, 2)], { type: 'application/json' }))

export function saveFile(name: string, file: Blob) {
  const url = URL.createObjectURL(file)
  Object.assign(document.createElement('a'), { href: url, download: name }).click()
  URL.revokeObjectURL(url)
}
