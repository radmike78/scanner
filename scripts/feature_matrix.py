"""Render the engineering matrix and gate register without dependencies or network access."""
import argparse
from base64 import b64encode
from hashlib import sha256
from html import escape
import json
from pathlib import Path
import re

DOCS = Path(__file__).resolve().parents[1] / "docs"
FEATURES = ("Feature", "Design", "Backend", "API or interface", "UI", "Execution",
            "Engineering validation", "Remaining development", "External", "Independent")
DELIVERY = ("Implementation", "Integration", "Development testing")
VALIDATION = ("External operational validation", "Independent qualification")
REFERENCES = ("Source", "Check", "Guide")
INDEX = ("Scope", *DELIVERY, *VALIDATION, *REFERENCES)
CONTROLS = ("Control for", "Authorization", "Failure handling", "Access source", "Failure source")
EXITS = ("Exit criterion", "Development status", "Evidence needed for completion", "Features")
GATES = ("Gate", "Available engineering evidence", "Owner's next action and missing proof")


def read_rows(source, header):
    """Parse the constrained, single-line Markdown tables used by the register."""
    section = None
    active = False
    for line in source.splitlines():
        if line.startswith("## "):
            section = line[3:]
        if not line.startswith("|"):
            active = False
            continue
        cells = tuple(value.strip() for value in line[1:-1].split("|"))
        if cells == header:
            active = True
        elif active and not all(re.fullmatch("-{3,}", c) for c in cells):
            if not section or not line.endswith("|") or len(cells) != len(header) or not all(cells):
                raise ValueError(f"Invalid {header[0]} row under {section}")
            yield section, dict(zip(header, cells))


def status_index(source):
    """Resolve local references using a strict subset of Markdown links."""
    statuses = {}
    for _, row in read_rows(source, INDEX):
        feature, _, label = row["Scope"].partition(" · ")
        if feature in statuses or not label:
            raise ValueError("Missing or duplicate status scope")
        if not all(row[key] in {"Complete", "Partial", "Open"} for key in DELIVERY):
            raise ValueError("Unknown engineering status")
        if any(row[key] != "Pending" for key in VALIDATION):
            raise ValueError("Check approval records before updating qualification")
        for key in REFERENCES:
            pattern = (r"\[([a-z0-9-]+)\]\(\1\.md\)" if key == "Guide" else
                       r"\[([a-z0-9_.-]+)\]\(\.\./((?:[a-z0-9_-]+/)*)\1\)")
            match = re.fullmatch(pattern, row[key])
            if not match:
                raise ValueError(f"Invalid {key} link for {feature}")
            path = "docs/" + match[1] + ".md" if key == "Guide" else match[2] + match[1]
            target = DOCS.parent / path
            if not target.resolve().is_relative_to(DOCS.parent) or not target.is_file():
                raise ValueError(f"Missing {key} reference for {feature}")
            row[key] = path
        if row["Check"] == row["Source"]:
            raise ValueError("Cite separate implementation and development checks")
        statuses[feature] = row
    return statuses


def control_index(source):
    """Link reviewed decisions to named functions. Never import or run target code."""
    result = {}
    declarations = {}
    link = re.compile(r"\[([A-Za-z_][A-Za-z_0-9]*)\]\(\.\./((?:pkg|internal|cmd|scripts|deploy)/"
                      r"(?:[a-z0-9_-]+/)*[a-z0-9_-]+\.(?:go|py|js))\)")
    function = re.compile(r"^(?:func (?:\([^)]+\) )?|def |(?:async )?function )([A-Za-z_][A-Za-z_0-9]*)\(")
    for _, row in read_rows(source, CONTROLS):
        feature = row.pop("Control for")
        if feature in result:
            raise ValueError(f"Duplicate control for {feature}")
        for field in ("Access source", "Failure source"):
            ref = link.fullmatch(row[field])
            if not ref:
                raise ValueError(f"Invalid {field} for {feature}")
            symbol, path = ref.groups()
            if path not in declarations:
                target = DOCS.parent / path
                if not target.resolve().is_relative_to(DOCS.parent) or not target.is_file():
                    raise ValueError(f"Missing control source for {feature}")
                locations = {}
                with target.open(encoding="utf-8") as stream:
                    for i, line in enumerate(stream, 1):
                        match = function.match(line)
                        if match:
                            locations.setdefault(match[1], []).append(i)
                declarations[path] = locations
            lines = declarations[path].get(symbol, [])
            if len(lines) != 1:
                raise ValueError(f"Missing or ambiguous control for {feature} in {path} ({symbol})")
            row[field] = f"{path}:{lines[0]} · {symbol}"
        result[feature] = row
    return result


def build(source, register, revision=None):
    """Reject truncated reports and unreviewed changes to the decision vocabulary."""
    if revision is not None and not re.fullmatch("[0-9a-f]{40}", revision):
        raise ValueError("Expected a full lowercase commit SHA")
    groups = []
    gate_names = set()
    for _, row in read_rows(register, GATES):
        if row["Gate"] in gate_names:
            raise ValueError("Repeated gate")
        gate_names.add(row["Gate"])
        groups.append({"Area": "Production gates", "Name": row.pop("Gate"),
                       "Status": "Open", **row})
    if len(groups) != 17 or "All 17 gates are open." not in register:
        raise ValueError("Verify the administrator register before updating gate status")
    cards = []
    for area, row in read_rows(source, EXITS):
        if row["Development status"] not in {"Partial", "Complete"}:
            raise ValueError("Review the evaluation exit decisions")
        cards.append({"Area": area, "Name": row.pop("Exit criterion"),
                      "Status": row.pop("Development status"), **row})
    if [c["Name"].partition(" · ")[0] for c in cards] != [f"E{i:02}" for i in range(1, 14)]:
        raise ValueError("Expected the ordered 13 evaluation criteria")
    referenced = set()
    statuses = status_index(source)
    for entry in cards:
        scopes = set()
        for first, last in re.findall(r"F([0-9]+)(?:–F([0-9]+))?", entry["Features"]):
            if len(first) > 3 or len(last) > 3:
                raise ValueError("Invalid feature number")
            if last and int(first) > int(last):
                raise ValueError("Reversed feature range")
            scopes.update(f"F{i:02}" for i in range(int(first), int(last or first) + 1))
        if not scopes or not scopes <= statuses.keys():
            raise ValueError("Missing scope dependency")
        referenced.update(scopes)
        # Cross-workspace navigation depends on all graphical integrations.
        dependencies = set(statuses) if entry["Name"].startswith("E11 ") else scopes
        incomplete = {stage: [k for k in sorted(dependencies) if statuses[k][stage] != "Complete"]
                      for stage in DELIVERY}
        if entry["Status"] == "Complete" and any(incomplete.values()):
            raise ValueError("Cannot close a criterion before its implementation, integration and tests")
        for stage, ids_left in incomplete.items():
            entry[stage+" outstanding"] = ", ".join(ids_left) or "None in linked scopes"
    controls = control_index(source)
    if controls.keys() != statuses.keys():
        raise ValueError("Every feature needs reviewed authorization and failure handling")
    ids = set()
    for area, row in read_rows(source, FEATURES):
        feature, directive, *name = row.pop("Feature").split(" · ")
        if (not name or not re.fullmatch("F[0-9]{2,}", feature) or feature in ids
                or not re.fullmatch(r"[0-9]+(, [0-9]+)*", directive)):
            raise ValueError(f"Invalid feature identity {feature}")
        ids.add(feature)
        if feature not in statuses:
            raise ValueError(f"Missing status for {feature}")
        if row["Independent"] not in {"Open · "+key for key in gate_names | {"benchmark"}}:
            raise ValueError("Unknown independent review")
        if not re.fullmatch(r"Open · .+", row["External"]):
            raise ValueError("Review external qualification before updating status")
        mode, _, scope = row["Execution"].partition(" · ")
        if not scope.strip():
            raise ValueError("Specify the execution boundary")
        if mode not in ("Review", "Run", "Trial", "Open"):
            raise ValueError("Unknown execution status")
        cards.append({"Area": area, "Name": feature+" · "+" · ".join(name), "Status": mode,
                      "Directive": directive, **statuses[feature], **row, **controls[feature]})
    if not {f"F{i:02}" for i in range(1, 62)} <= ids:
        raise ValueError("Missing baseline features")
    if referenced != ids or ids != set(statuses):
        raise ValueError("Every feature must be referenced by an evaluation criterion")
    return {"schema": "krino.feature-matrix/v1", "revision": revision,
            "features": len(ids), "criteria": 13, "production_gates": len(groups),
            "rows": cards + groups}


STYLE = """
*{box-sizing:border-box}
[hidden]{display:none!important}
body{margin:auto;max-width:960px;padding:3vw 20px 72px;background:#f4f7fa;color:#10273f;font:16px/1.52 system-ui,sans-serif}
header{display:flex;align-items:center;gap:13px;color:#335168;font-size:.88rem}
header b{font-size:1rem;color:white;background:#006857;padding:5px 13px;border-radius:8px}
h1{letter-spacing:-.035em;font-size:clamp(1.8rem,5vw,2.5rem);margin:22px 0 6px}
h2{font-size:1.15rem;margin:28px 0 10px}
h3{font-size:1rem;margin:20px 24px 0;color:#006155;border-top:1px solid #d5e0e7;padding-top:16px}
h3+dl{margin-top:8px}
p{margin:6px 0 12px;max-width:76ch;color:#445972}
form{display:flex;gap:14px;align-items:end;flex-wrap:wrap;margin:22px 0 12px}
label{font-size:.87rem;font-weight:650;flex:auto;min-width:0}
label:first-child{flex-grow:6}
button,input,select{display:block;border:1px solid #91a1b1;border-radius:8px;font:400 1rem system-ui;color:inherit;padding:11px;background:white;min-height:46px}
input,select{width:100%;margin-top:4px}
button{color:#006155;border:1px solid #006857;cursor:pointer;font-weight:650}
:focus-visible{outline:3px solid #1671e2;outline-offset:2px}
summary{cursor:pointer;padding:15px 18px;display:flex;align-items:baseline;gap:12px;font-weight:600}
summary::before{content:'+';color:#006857}
summary span{color:#375470;font-size:.86rem;font-weight:500;margin-left:auto;text-align:right;max-width:42%}
details{background:white;border:1px solid #d5e0e7;margin:5px 0;border-radius:9px;overflow-wrap:anywhere}
details[open] summary{color:#005e53;background:#e3f4ee;border-radius:9px 9px 0 0}
details[open] summary::before{content:'−'}
dl{margin:18px 24px;display:grid;grid-template-columns:175px minmax(0,1fr);gap:12px}
dt{font-weight:650;color:#355069}dd{margin:0}
#total{font-size:.94rem;color:#34516b}
[data-mode=Open] summary span{color:#8a3b00}
@media(max-width:640px){dl{display:block}dt{margin-top:10px}summary{display:block;padding:13px}summary::before{margin-right:8px}summary span{display:block;max-width:none;margin-left:18px;text-align:left}label{width:100%}form{gap:8px}button{width:100%}}
"""
SCRIPT = """
const form=document.querySelector('form'), q=document.querySelector('#q');
const areas=Array.from(document.querySelectorAll('section'),section=>({
  section, title:section.querySelector('h2').textContent,
  rows:Array.from(section.querySelectorAll('details'),row=>({
    row, text:Array.from(row.querySelectorAll('summary,dt,dd'),n=>n.textContent).join(' ').toLowerCase()
  }))
}));
function filter(){
  const words=q.value.toLowerCase().trim().split(/\\s+/);
  let count=0;
  for(const {section,title,rows} of areas){
    const scope=!form.area.value||form.area.value===title;
    let visible=0;
    for(const {row,text} of rows){
      const work=form.work.value;
      const matches=!work||row.dataset.work.split(',').includes(work);
      row.hidden=!matches||!scope||!!(form.mode.value&&form.mode.value!==row.dataset.mode)||!words.every(word=>text.includes(word));
      if(!row.hidden)visible++;
    }
    section.hidden=!visible;
    count+=visible;
  }
  document.querySelector('#total').textContent=count?count+' matching '+(count===1?'row':'rows'):'No rows match. Try clearing the filters.';
}
form.oninput=filter;form.onchange=filter;
form.onreset=()=>setTimeout(()=>{filter();q.focus()},0);
form.onsubmit=e=>e.preventDefault();
form.hidden=false;filter();
"""


def policy_hash(content):
    return "'sha256-" + b64encode(sha256(content.encode()).digest()).decode() + "'"


FEATURE_SECTIONS = (
    ("", ("Execution", "UI", "Remaining development")),
    ("Access and safeguards", ("Authorization", "Failure handling", "Access source", "Failure source")),
    ("Delivery", ("Scope", *DELIVERY, "Engineering validation")),
    ("Qualification", ("External operational validation", "External", "Independent qualification", "Independent")),
    ("Implementation references", ("Design", "Backend", "API or interface", *REFERENCES, "Directive")),
)


def render(data):
    groups = {}
    for row in data["rows"]:
        groups.setdefault(row["Area"], []).append(row)
    label = "Working copy" if data["revision"] is None else escape(data["revision"][:12])
    out = [f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src {policy_hash(STYLE)}; script-src {policy_hash(SCRIPT)}; base-uri 'none'; form-action 'none'">
<title>Krino · Evaluation coverage</title><style>{STYLE}</style></head><body>
<header><b>Krino</b> Evaluation · {label}</header><main>
<h1>What you can evaluate</h1>
<p>Explore {data['features']} capabilities and {data['criteria']} release criteria. Open a row to see the supported scope, access controls, error handling and remaining work.</p>
<p>Review means a proposal or evidence check. Trial means a controlled exercise. Run means the named operation is available. Development status applies to the named scope. All 17 production gates remain open.</p>
<form hidden><label>Search<input id="q" type="search" maxlength="128" placeholder="Try Python, AI or OIDC"></label>"""]
    stages = {f"{key} · {record[key]}" for record in data["rows"] if "Scope" in record
              for key in DELIVERY}
    for label, field, values in (("Area", "area", groups),
                                 ("Development", "work", sorted(stages)),
                                 ("Status", "mode", sorted({row["Status"] for row in data["rows"]}))):
        out.append(f'<label>{label}<select name="{field}"><option value="">All</option>')
        out.extend(f'<option>{escape(item)}</option>' for item in values)
        out.append('</select></label>')
    out.append('<button type="reset">Clear filters</button></form><div id="total" role="status"></div>')
    for area, entries in groups.items():
        out.append(f"<section><h2>{escape(area)}</h2>")
        for row in entries:
            title, status = escape(row["Name"]), escape(row["Status"])
            work = ",".join(f"{key} · {row[key]}" for key in DELIVERY if key in row)
            out.append(f'<details data-mode="{status}" data-work="{escape(work)}"><summary>{title} <span>{status}</span></summary>')
            if "Scope" in row:
                sections = FEATURE_SECTIONS
            else:
                sections = [("", [k for k in row if k not in ("Area", "Name", "Status")])]
            for heading, fields in sections:
                if heading:
                    out.append(f"<h3>{heading}</h3>")
                out.append("<dl>")
                for field in fields:
                    out.append(f"<dt>{escape(field)}</dt><dd>{escape(row[field])}</dd>")
                out.append("</dl>")
            out.append("</details>")
        out.append("</section>")
    out.append(f"</main><script>{SCRIPT}</script></body></html>")
    return "\n".join(out)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--html", type=Path)
    parser.add_argument("--json", type=Path)
    parser.add_argument("--revision")
    args = parser.parse_args()
    if not args.html and not args.json:
        parser.error("Specify --html or --json")
    data = build((DOCS / "feature-completion.md").read_text(encoding="utf-8"),
                 (DOCS / "administrator-acceptance.md").read_text(encoding="utf-8"), args.revision)
    for target, content in ((args.html, render(data)), (args.json, json.dumps(data, ensure_ascii=False, indent=2))):
        if target:
            with target.open("x", encoding="utf-8", newline="\n") as file:
                file.write(content + "\n")


if __name__ == "__main__":
    main()
