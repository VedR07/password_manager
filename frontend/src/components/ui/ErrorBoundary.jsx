import { Component } from 'react';
import { ErrorState } from './primitives.jsx';


export class ErrorBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { failed: false };
  }

  static getDerivedStateFromError() {
    return { failed: true };
  }

  componentDidUpdate(prevProps) {
    if (this.state.failed && prevProps.resetKey !== this.props.resetKey) this.setState({ failed: false });
  }

  render() {
    if (this.state.failed) {
      return (
        <ErrorState title="This screen could not be displayed" onRetry={() => this.setState({ failed: false })}>
          Your vault data is safe. Try again, or go to another tab.
        </ErrorState>
      );
    }
    return this.props.children;
  }
}
