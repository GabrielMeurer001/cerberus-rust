export const number = (value: number) => value.toLocaleString('pt-BR')

export const duration = (ms: number) => {
  const seconds = Math.floor(ms / 1000)
  return [Math.floor(seconds / 60), seconds % 60].map(value => String(value).padStart(2, '0')).join(':')
}

export const clock = (ms: number) => new Intl.DateTimeFormat('pt-BR', {
  hour: '2-digit', minute: '2-digit', second: '2-digit',
}).format(ms)

export const date = (ms: number) => new Intl.DateTimeFormat('pt-BR', {
  day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit',
}).format(ms)
