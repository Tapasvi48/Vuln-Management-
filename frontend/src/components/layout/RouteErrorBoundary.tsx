import { Component, type ErrorInfo, type ReactNode } from "react";

/**
 * Catches a render error from the routed page and shows it in place, instead of letting it
 * unmount the whole tree.
 *
 * Added after a crash inside one chart component blanked every screen in the app — the
 * rail, the top bar and all navigation went with it, so there was no way to tell which
 * page was broken or to move somewhere that worked. A page-scoped boundary keeps the shell
 * alive and names the failure.
 */
export class RouteErrorBoundary extends Component<
  { children: ReactNode },
  { error: Error | null }
> {
  state: { error: Error | null } = { error: null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    // Keep the component stack — it is what identifies which page failed.
    console.error("Route render failed:", error, info.componentStack);
  }

  render() {
    const { error } = this.state;
    if (!error) return this.props.children;

    return (
      <div className="panel panel-p" style={{ maxWidth: "72ch" }}>
        <div className="sect-title">This screen failed to render</div>
        <p className="hint" style={{ marginTop: 8 }}>
          The rest of the console still works — use the rail to move elsewhere. The error
          below is the actual failure, not a summary.
        </p>
        <pre
          className="mono"
          style={{
            marginTop: 14,
            padding: 12,
            borderRadius: 10,
            background: "var(--panel-2)",
            color: "#fca5a5",
            fontSize: 12,
            whiteSpace: "pre-wrap",
            overflowX: "auto",
          }}
        >
          {error.name}: {error.message}
        </pre>
        <button
          className="btn btn-primary"
          style={{ marginTop: 14 }}
          onClick={() => this.setState({ error: null })}
        >
          Try rendering again
        </button>
      </div>
    );
  }
}
