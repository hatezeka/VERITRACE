import { Component, type ErrorInfo, type ReactNode } from 'react';
import { ErrorState } from '../components/ui/States';

interface Props {
  children: ReactNode;
  /** Changing the key resets the boundary (e.g. on navigation). */
  resetKey?: string;
  label?: string;
}
interface State {
  error: Error | null;
  resetKey?: string;
}

/** Contains render failures to one region; message is sanitized and length-bounded. */
export class ErrorBoundary extends Component<Props, State> {
  override state: State = { error: null, resetKey: this.props.resetKey };

  static getDerivedStateFromError(error: Error): Partial<State> {
    return { error };
  }

  static getDerivedStateFromProps(props: Props, state: State): Partial<State> | null {
    if (props.resetKey !== state.resetKey) return { error: null, resetKey: props.resetKey };
    return null;
  }

  override componentDidCatch(error: Error, info: ErrorInfo) {
    // Local console only; no telemetry is sent from the prototype.
    console.warn('[ErrorBoundary]', this.props.label ?? 'region', error.message.slice(0, 200), info.componentStack?.slice(0, 200));
  }

  override render() {
    if (this.state.error) {
      return (
        <ErrorState
          title={`${this.props.label ?? 'This region'} failed to render`}
          message="A rendering error was contained to this region. Other parts of the page remain usable."
          correlationId="corr-client-render"
          onRetry={() => this.setState({ error: null })}
        />
      );
    }
    return this.props.children;
  }
}
