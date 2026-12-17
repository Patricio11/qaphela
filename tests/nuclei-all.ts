import { NUCLEI_TEMPLATE_LISTS } from "@/lib/runners/nuclei";
import { NUCLEI_RAW } from "@/lib/runners/nuclei-left-out";

/** Everything a profile could hold, reviewed or not. For tests of the second line of defence only: no scan is given this. */
export const everyTemplate = (intrusive: boolean, raw = false): string =>
  raw ? NUCLEI_RAW.filter((one) => intrusive || one.standard).map((one) => one.path).join(",") : NUCLEI_TEMPLATE_LISTS[intrusive ? "deep" : "standard"];
