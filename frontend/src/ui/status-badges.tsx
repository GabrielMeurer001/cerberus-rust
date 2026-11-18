import { assessmentLabels, coverageLabels, stateLabels, type Assessment, type ReadStatus, type ScanState } from '../domain/contracts'
import { Badge } from './primitives'

export function AssessmentBadge({ value }: { value: Assessment }) {
  const tones = { threat_identified: 'danger', suspicious: 'warning', no_evidence_detected: 'success', inconclusive: 'neutral' }
  return <Badge tone={tones[value]}>{assessmentLabels[value]}</Badge>
}

export function CoverageBadge({ value }: { value: ReadStatus }) {
  return <Badge tone={value === 'complete' ? 'success' : 'warning'}>{coverageLabels[value]}</Badge>
}

export function StateBadge({ value }: { value: ScanState }) {
  const tones = { created: 'info', running: 'info', completed: 'success', completed_with_errors: 'warning', cancelled: 'neutral', failed: 'danger' }
  return <Badge tone={tones[value]}>{stateLabels[value]}</Badge>
}
