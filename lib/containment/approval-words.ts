/** What the dialog says and sends back. Apart from approval.ts, because the browser cannot load what that needs. */

/** For the check that the person was shown, and for the yes while the scan waits in the queue. */
export const VALID_MINUTES = 30;

export const NO_REAL_DATA = "No volume or database in this group holds a copy of production data.";
export const APPROVE_CHANGES = "I have read what these tests do, and approve it for this one scan.";

/** Level 3: the same two boxes for a test system outside Docker, where nothing of a container can be checked. */
export const NO_REAL_DATA_OUTSIDE = "This system holds only test data, no copy of production data, and it can be reset.";
export const NOT_CHECKED = "Qaphela cannot check this system: not whether its data is real, and not whether anything it does leaves it, such as a message to a person or a call to another system. Only you can say that.";
/** Why the recovery check and the templates stay behind on such a system. */
export const ONLY_IN_A_CONTAINER = "It runs only in a container whose containment Qaphela checked";

/** Both boxes, and what they were ticked for. */
export interface ApprovalInput {
  plan: string;
  fingerprint: string;
  noRealData: boolean;
  approved: boolean;
  /** Level 3: the yes was given for a test system outside Docker, as the dialog said. */
  uncontained?: boolean;
}
