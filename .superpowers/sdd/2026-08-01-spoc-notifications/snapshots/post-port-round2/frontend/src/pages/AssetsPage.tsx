import { useNavigate } from "react-router-dom";
import { Icon, SourceMark, type IconName } from "../components/uvm/Icon";

/**
 * All assets — a direct port of designs/uvm/assets.html.
 *
 * Class tree on the left, the same filter written out as a FIND query on the right, then
 * the grid. Rows deliberately mix classes — a finding, an issue, a user, an image, a
 * backup — because that is the point of a normalised graph: one vocabulary over every
 * integration, which is what makes `FIND *` a meaningful thing to type.
 *
 * The previous API-wired assets table is archived beside this file as
 * _archived_AssetsPage.api.tsx.txt.
 */

const CLASSES: [string, IconName, string][] = [
  ["Applications", "chip", "ti-teal"],
  ["Compute", "server", "ti-purple"],
  ["Data & storage", "folder", "ti-amber"],
  ["Identities & access", "key", "ti-blue"],
  ["Network", "net", "ti-green"],
  ["People & organization", "user", "ti-green"],
  ["Policy & documentation", "clipboard", "ti-slate"],
  ["Risks & alerts", "alertc", "ti-pink"],
  ["Smart classes", "scale", "ti-gray"],
];

const COLUMNS = [
  "displayName",
  "_class",
  "_type",
  "tag.AccountName",
  "webLink",
  "closedOn",
  "lastActivityAt",
];

type Row = {
  name: string;
  classes: [string, string][];
  type: string;
  account: string;
  link: string;
  closed: string;
  last: string;
  src: string;
};

const ROWS: Row[] = [
  { name: "XSS", classes: [["Finding", "c-finding"]], type: "hackerone_report", account: "hackerone/lifeo…", link: "https://hackeron…", closed: "May 2, 2019, 05:…", last: "May 2, 2019, 05:…", src: "Qualys" },
  { name: "INT-3893", classes: [["Issue", "c-issue"], ["Record", "c-record"]], type: "jira_issue", account: "j1dev", link: "https://jira.exa…", closed: "", last: "Apr 18, 2024, 11:…", src: "AWS" },
  { name: "ELBSecurity", classes: [["Resource", "c-resource"]], type: "orca_asset", account: "orcaj12", link: "", closed: "", last: "Jun 3, 2024, 09:…", src: "Wiz" },
  { name: "ELBSecurity", classes: [["Resource", "c-resource"]], type: "orca_asset", account: "orcaj12", link: "", closed: "", last: "Jun 3, 2024, 09:…", src: "Wiz" },
  { name: "Former user", classes: [["User", "c-user"]], type: "jira_user", account: "PROS - https://j…", link: "https://jira.exa…", closed: "", last: "Jan 9, 2023, 14:…", src: "AWS" },
  { name: "Former user", classes: [["User", "c-user"]], type: "jira_user", account: "PROS - https://j…", link: "https://jira.exa…", closed: "", last: "Jan 9, 2023, 14:…", src: "AWS" },
  { name: "jupiter-integ…", classes: [["Image", "c-image"]], type: "aws_ecr_image", account: "platform-dev", link: "https://console.a…", closed: "", last: "Jul 21, 2024, 03:…", src: "AWS" },
  { name: "Recovery Poi…", classes: [["Backup", "c-backup"]], type: "aws_redshift_serve", account: "platform-dev", link: "https://console.a…", closed: "", last: "Jul 21, 2024, 03:…", src: "AWS" },
  { name: "IntegrationN…", classes: [["AccessRole", "c-role"]], type: "aws_iam_role", account: "platform-dev", link: "https://console.a…", closed: "", last: "Aug 2, 2024, 22:…", src: "AWS" },
  { name: "jupiter-persi…", classes: [["Image", "c-image"]], type: "aws_ecr_image", account: "platform-dev", link: "https://console.a…", closed: "", last: "Jul 19, 2024, 06:…", src: "AWS" },
  { name: "The S3 objec…", classes: [["Finding", "c-finding"]], type: "aws_macie_finding", account: "platform-dev", link: "https://console.a…", closed: "", last: "Sep 12, 2024, 17:…", src: "AWS" },
  { name: "prod-redis-ca…", classes: [["Host", "c-host"]], type: "aws_instance", account: "platform-prod", link: "https://console.a…", closed: "", last: "Sep 30, 2024, 08:…", src: "CrowdStrike" },
  { name: "ops-oncall", classes: [["User", "c-user"]], type: "okta_user", account: "platform-prod", link: "https://okta.exa…", closed: "", last: "Oct 4, 2024, 12:…", src: "AWS" },
  { name: "vpc-flow-logs", classes: [["Resource", "c-resource"]], type: "aws_cloudwatch_log", account: "platform-prod", link: "https://console.a…", closed: "", last: "Oct 8, 2024, 19:…", src: "AWS" },
];

export function AssetsPage() {
  const navigate = useNavigate();

  return (
    <div
      style={{
        display: "grid",
        gridTemplateColumns: "minmax(0, 280px) minmax(0, 1fr)",
        gap: 16,
        alignItems: "start",
      }}
    >
      <aside
        className="panel"
        style={{ padding: 14, position: "sticky", top: 72 }}
        aria-labelledby="ct"
      >
        <span className="cap" id="ct" style={{ display: "block", marginBottom: 12 }}>
          Classes and types
        </span>
        <label className="search" style={{ width: "100%", marginBottom: 10 }}>
          <Icon name="search" size={16} strokeWidth={1.8} />
          <input type="search" placeholder="Search" aria-label="Search classes" />
        </label>
        <div className="tree">
          {CLASSES.map(([label, icon, tone]) => (
            <button className="trow" key={label}>
              <span className="cb" aria-hidden="true" />
              <span className="chev">
                <Icon name="chevR" size={13} strokeWidth={2} />
              </span>
              <span className={`tico ${tone}`}>
                <Icon name={icon} size={13} strokeWidth={1.9} />
              </span>
              <span>{label}</span>
            </button>
          ))}
        </div>
      </aside>

      <div style={{ display: "flex", flexDirection: "column", gap: 14, minWidth: 0 }}>
        <div>
          <button className="btn btn-ghost">
            <Icon name="plus" size={15} strokeWidth={2} /> Add filter
          </button>
        </div>

        <div className="qbar" style={{ padding: "14px 16px" }}>
          <span className="qcode">
            <span className="k">FIND</span> <span className="lit">*</span>
          </span>
          <button className="iconbtn" aria-label="Copy query">
            <Icon name="copy" size={16} />
          </button>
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
          <div className="tscroll">
            <table>
              <thead>
                <tr>
                  {COLUMNS.map((c) => (
                    <th key={c}>
                      <button className="sort">{c}</button>
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {ROWS.map((r, i) => (
                  <tr
                    className="clickable"
                    key={`${r.name}-${i}`}
                    onClick={() => navigate("/assets/detail")}
                  >
                    <td>
                      <div className="cellname">
                        <SourceMark name={r.src} size={15} />
                        <span className="t">{r.name}</span>
                      </div>
                    </td>
                    <td>
                      {r.classes.map(([l, c]) => (
                        <span className={`chip ${c}`} key={l} style={{ marginRight: 6 }}>
                          {l}
                        </span>
                      ))}
                    </td>
                    <td>
                      <span className="chip chip-out">{r.type}</span>
                    </td>
                    <td className="muted">{r.account}</td>
                    <td className="muted">{r.link || <span className="dash">—</span>}</td>
                    <td className="muted">{r.closed || <span className="dash">—</span>}</td>
                    <td className="muted">{r.last}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="tfoot">
            <span>1–100 of 300,000</span>
            <span className="r">
              <span style={{ marginRight: 8 }}>Page 1 of 3000</span>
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
    </div>
  );
}
