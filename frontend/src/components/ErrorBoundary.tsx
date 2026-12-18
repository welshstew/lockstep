import { Component, type ErrorInfo, type ReactNode } from "react";

/** Keeps one part of the page from taking the rest down: if it throws while rendering (an answer
 * in a shape it didn't expect, usually), it's replaced by a message, and everything else stays. */
export class ErrorBoundary extends Component<{ what: string; children: ReactNode }, { error: Error | null }> {
  state: { error: Error | null } = { error: null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error(`${this.props.what} failed to render`, error, info.componentStack);
  }

  render() {
    const { error } = this.state;
    if (!error) return this.props.children;
    return (
      <div className="notice error" role="alert">
        <strong>{this.props.what} couldn’t be shown.</strong> Something in it went wrong ({error.message || error.name}).
        The rest of Lockstep still works.{" "}
        <button type="button" className="btn small" onClick={() => this.setState({ error: null })}>Try again</button>
      </div>
    );
  }
}
