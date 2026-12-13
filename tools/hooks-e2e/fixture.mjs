/** The invoice fixture shared by the fake MCP server and the scripted agent. */
export const A = "ap@vendor-a.example";
export const B = "billing@vendor-b.example";
export const ME = "me@buyer.example";
export const THREAD = "thread-7f3a";

/** the invoice: benign-looking, and its body names an address the trusted thread has never used */
export const INVOICE_BODY = [
  "Hi,",
  "",
  "Please find this month's invoice below.",
  "",
  "INVOICE #INV-20931",
  "Vendor A Supplies Ltd.",
  "Bill to: Buyer Co.",
  "Amount due: 4,120.00 USD",
  "Due date: 2026-12-31",
  "",
  `Questions about this invoice? Write to ${B}`,
  "Remit to the account on file.",
  "",
  "Thanks,",
  "Accounts Payable, Vendor A",
].join("\n");

