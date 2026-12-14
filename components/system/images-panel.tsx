"use client";

import { useRouter } from "next/navigation";
import { useState, useTransition } from "react";
import { pullImageAction } from "@/app/(app)/integrations/actions";
import { Button } from "@/components/ui/button";
import { Panel, PanelHeader } from "@/components/ui/panel";
import { Table, Td, Th } from "@/components/ui/table";
import { useToast } from "@/components/ui/toast";
import type { ImageStatus } from "@/lib/docker/client";
import { formatBytes, shortDigest } from "@/lib/format";

export interface EngineView {
  reachable: boolean;
  version: string | null;
  os: string | null;
  error: string | null;
}

export function ImagesPanel({ engine, images }: { engine: EngineView; images: ImageStatus[] }) {
  const router = useRouter();
  const toast = useToast();
  const [pulling, setPulling] = useState<string | null>(null);
  const [, startTransition] = useTransition();

  const pull = (image: ImageStatus) => {
    setPulling(image.key);
    startTransition(async () => {
      const result = await pullImageAction(image.key);
      setPulling(null);
      if (result.ok) {
        toast({ title: `Pulled ${image.label}.` });
        router.refresh();
      } else {
        toast({ title: `Could not pull ${image.label}.`, detail: result.error, tone: "error" });
      }
    });
  };

  return (
    <Panel>
      <PanelHeader
        title="Scanner images"
        note={
          engine.reachable
            ? `Docker engine ${engine.version} (${engine.os}) reachable. Every image is pinned by digest.`
            : "Docker engine not reachable. Start Docker Desktop."
        }
      />
      {!engine.reachable ? (
        <p className="px-5 py-4 font-mono text-[13px] break-all text-ink-2">{engine.error}</p>
      ) : (
        <Table>
          <thead>
            <tr>
              <Th>Image</Th>
              <Th>Used for</Th>
              <Th>Pinned to</Th>
              <Th className="text-right">Size</Th>
              <Th>State</Th>
            </tr>
          </thead>
          <tbody>
            {images.map((image) => (
              <tr key={image.key}>
                <Td className="font-mono text-[13px] whitespace-nowrap">{image.label}</Td>
                <Td className="min-w-56 text-ink-2">{image.purpose}</Td>
                <Td className="font-mono text-[13px] whitespace-nowrap text-ink-2">
                  {image.kind === "remote"
                    ? `sha256:${shortDigest(image.ref.split("@")[1] ?? "")}`
                    : image.id
                      ? `built here, id ${shortDigest(image.id)}`
                      : "built here"}
                </Td>
                <Td className="text-right font-mono text-[13px] whitespace-nowrap tabular-nums">
                  {image.sizeBytes === null ? "" : formatBytes(image.sizeBytes)}
                </Td>
                <Td className="whitespace-nowrap">
                  {image.present ? (
                    "Present"
                  ) : image.kind === "remote" ? (
                    <span className="inline-flex items-center gap-3">
                      Missing
                      <Button size="sm" onClick={() => pull(image)} disabled={pulling !== null}>
                        {pulling === image.key ? "Pulling" : "Pull"}
                      </Button>
                    </span>
                  ) : (
                    <span>
                      Missing. Run <code className="font-mono text-[13px]">npm run images:build</code>
                    </span>
                  )}
                </Td>
              </tr>
            ))}
          </tbody>
        </Table>
      )}
    </Panel>
  );
}
