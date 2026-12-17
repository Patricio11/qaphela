/** What the dialog says and sends back. Apart from approval.ts, because the browser cannot load what that needs. */

/** For the check that the person was shown, and for the yes while the scan waits in the queue. */
export const VALID_MINUTES = 30;

export const NO_REAL_DATA = "No volume or database in this group holds a copy of production data.";
export const APPROVE_CHANGES = "I have read what these tests do, and approve it for this one scan.";

/** Both boxes, and what they were ticked for. */
export interface ApprovalInput {
  plan: string;
  fingerprint: string;
  noRealData: boolean;
  approved: boolean;
}
