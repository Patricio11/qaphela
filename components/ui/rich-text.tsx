import { Fragment } from "react";

/** Plain text in which `backticks` mark code. Nothing else is interpreted, so tool output cannot inject markup. */
export function RichText({ text }: { text: string }) {
  return (
    <>
      {text.split("`").map((part, index) =>
        index % 2 === 1 ? (
          <code key={index} className="rounded-mark bg-panel-2 px-1 font-mono text-[13px]">
            {part}
          </code>
        ) : (
          <Fragment key={index}>{part}</Fragment>
        ),
      )}
    </>
  );
}
