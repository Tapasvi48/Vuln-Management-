import { useNavigate } from "react-router-dom";
import { Icon, SourceMark } from "../components/uvm/Icon";

/**
 * Query results — a direct port of designs/uvm/results.html.
 *
 * The executed query stays visible above its own output, syntax-coloured, because a table
 * of three rows means nothing without the question that produced it. Column names keep the
 * graph's own casing (`_class`, `secretsDetected`) rather than being prettified — renaming
 * them in the UI would break the mental link back to the query text directly above.
 *
 * The empty space under the last row is deliberate: it reads as "this is the whole
 * answer", not as a page that failed to fill.
 */

const COLUMNS = [
  "displayName",
  "_class",
  "_type",
  "secretsDetected",
  "ownerId",
  "instanceOptions.h…",
  "deviceId",
  "hostname",
  "secretsDetectedIn…",
  "rootDeviceName",
];

const ROWS = [
  { n: "pritunl-vpn", secrets: "false", owner: "564077667165", opt: "false", dev: "arn:aws:ec2:us-…", host: "ec2-107-20-208…", sIn: "false", root: "/dev/xvda" },
  { n: "test-efs", secrets: "false", owner: "142398712004", opt: "false", dev: "arn:aws:ec2:us-…", host: "ec2-3-82-194-62", sIn: "false", root: "/dev/xvda" },
  { n: "SamP-Halo-Test", secrets: "", owner: "564077667165", opt: "false", dev: "arn:aws:ec2:us-…", host: "ec2-54-81-252-…", sIn: "", root: "/dev/sda1" },
];

export function QueryResultsPage() {
  const navigate = useNavigate();

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
      <div className="qbar">
        <button className="qbadge">
          &lt;/&gt; J1QL <span style={{ color: "var(--fg-3)" }}>▾</span>
        </button>
        <div className="qcode">
          <span className="k">FIND</span> <span className="ent">Host</span>{" "}
          <span className="k">WITH</span> <span className="ent">public</span>{" "}
          <span className="op">=</span> <span className="lit">true</span>{" "}
          <span className="k">AND</span> <span className="ent">tag.Production</span>{" "}
          <span className="op">!=</span> <span className="lit">undefined</span>{" "}
          <span className="k">THAT</span> <span className="op">!</span>
          <span className="k">HAS</span> <span className="ent">HostAgent</span>{" "}
          <span className="k">LIMIT</span> <span className="lit">10</span>
        </div>
        <span className="qact">
          <button className="iconbtn" aria-label="Good result">
            <Icon name="check" size={16} strokeWidth={2} />
          </button>
          <button className="iconbtn" aria-label="Query settings">
            <Icon name="gear" size={17} />
          </button>
        </span>
      </div>

      <section className="tablewrap">
        <div className="tbar">
          <button className="sel">
            <Icon name="table" size={15} /> Table <Icon name="chevD" size={14} strokeWidth={1.9} />
          </button>
          <button className="iconbtn" style={{ marginLeft: "auto" }} aria-label="Grid options">
            <Icon name="kebab" size={17} strokeWidth={2} />
          </button>
        </div>
        <div className="tscroll" style={{ minHeight: 420 }}>
          <table>
            <thead>
              <tr>
                {COLUMNS.map((c, i) => (
                  <th key={c}>
                    <button className="sort">
                      {c}
                      {i > 2 ? <Icon name="sortv" size={12} strokeWidth={2} /> : null}
                    </button>
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {ROWS.map((r) => (
                <tr className="clickable" key={r.n} onClick={() => navigate("/assets/detail")}>
                  <td>
                    <div className="cellname">
                      <span className="cb" aria-hidden="true" />
                      <SourceMark name="AWS" size={15} />
                      <span className="t">{r.n}</span>
                    </div>
                  </td>
                  <td>
                    <span className="chip c-host">Host</span>
                  </td>
                  <td>
                    <span className="chip chip-out">aws_instance</span>
                  </td>
                  <td className="muted">{r.secrets || <span className="dash">—</span>}</td>
                  <td className="muted">{r.owner}</td>
                  <td className="muted">{r.opt}</td>
                  <td className="muted">{r.dev}</td>
                  <td className="muted">{r.host}</td>
                  <td className="muted">{r.sIn || <span className="dash">—</span>}</td>
                  <td className="muted">{r.root}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="tfoot">
          <span>1–3 of 3</span>
          <span className="r">
            <span style={{ marginRight: 8 }}>Page 1 of 1</span>
            <button className="pgbtn" aria-label="First page" style={{ transform: "scaleX(-1)" }}>
              <Icon name="chevR" size={14} strokeWidth={2} />
            </button>
            <button className="pgbtn" aria-label="Previous page" style={{ transform: "scaleX(-1)" }}>
              <Icon name="chevR" size={14} strokeWidth={2} />
            </button>
            <button className="pgbtn" aria-label="Next page">
              <Icon name="chevR" size={14} strokeWidth={2} />
            </button>
            <button className="pgbtn" aria-label="Last page">
              <Icon name="chevR" size={14} strokeWidth={2} />
            </button>
          </span>
        </div>
      </section>
    </div>
  );
}
