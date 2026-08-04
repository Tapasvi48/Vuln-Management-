/**
 * Where a field's values actually come from - shown as help text wherever the field is
 * labelled, so nobody mistakes an inventory-mapped template field for something the scanner
 * reported.
 *
 * The distinction that matters: the Nessus/Tenable scan tells us what is wrong with a host.
 * The inventory spreadsheet tells us who owns it, what kind of node it is, and which OEM it
 * came from. Those are stamped onto hosts by app/ingestion/inventory_matcher.py and rolled
 * into each vulnerability group by app/grouping/pipeline.py.
 */
export const OEM_PROVENANCE_HELP =
  "OEM is a template field mapped from the uploaded inventory spreadsheet, not a value read " +
  "out of the Nessus/Tenable scan. Where no inventory column has been mapped to it yet, this " +
  "falls back to the vendor parsed from the scan's CPE string.";

export const FIELD_PROVENANCE_HELP: Record<string, string> = {
  oem_vendor: OEM_PROVENANCE_HELP,
  node_type:
    "Node type is stamped onto hosts by the inventory match, then rolled into the group's dedup key.",
  owner: "Accountable person, mapped from the uploaded inventory spreadsheet.",
  software_product: "Product name parsed from the scan's CPE string.",
};
