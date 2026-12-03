export interface Appearance {
  palette: 'plum' | 'forest' | 'night'
  density: 'comfortable' | 'compact'
  font: 'normal' | 'mono'
  layout: 'standard' | 'charts-first'
  charts: 'classic' | 'contrast'
  sound: boolean
}
const defaults: Appearance = {
  palette: 'plum',
  density: 'comfortable',
  font: 'normal',
  layout: 'standard',
  charts: 'classic',
  sound: false,
}
export const appearanceKey = 'cerberus.studio.appearance.v1'
export function readAppearance(): Appearance {
  try {
    const input = JSON.parse(localStorage.getItem(appearanceKey) ?? 'null')
    if (!input || typeof input !== 'object') return defaults
    return {
      palette: input.palette === 'forest' || input.palette === 'night' ? input.palette : 'plum',
      density: input.density === 'compact' ? 'compact' : 'comfortable',
      font: input.font === 'mono' ? 'mono' : 'normal',
      layout: input.layout === 'charts-first' ? 'charts-first' : 'standard',
      charts: input.charts === 'contrast' ? 'contrast' : 'classic',
      sound: input.sound === true,
    }
  } catch {
    return defaults
  }
}
