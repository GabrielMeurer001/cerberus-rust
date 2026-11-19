import { Component, type ErrorInfo, type ReactNode } from 'react'
import { Empty, PageHeading } from './primitives'

interface Props {
  children: ReactNode
}

interface State {
  error?: Error
}

/** Impede que uma falha inesperada de render desmonte o app inteiro em tela preta. */
export class ErrorBoundary extends Component<Props, State> {
  state: State = {}

  static getDerivedStateFromError(error: Error): State {
    return { error }
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error('Erro ao renderizar tela do Cerberus:', error, info.componentStack)
  }

  render() {
    if (!this.state.error) return this.props.children
    return <>
      <PageHeading title="Não foi possível exibir esta tela" />
      <section className="panel">
        <Empty
          title="Ocorreu um erro inesperado"
          action={<div className="empty-actions">
            <button type="button" className="button secondary compact" onClick={() => this.setState({ error: undefined })}>
              Tentar novamente
            </button>
            <a className="button ghost compact" href="#/inicio">Voltar ao Dashboard</a>
          </div>}
        >
          {this.state.error.message || 'Falha interna ao montar os dados da tela.'}
        </Empty>
      </section>
    </>
  }
}
