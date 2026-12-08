import { DemoShell } from "@/components/DemoShell";
import { LiveDemo } from "@/features/demo/LiveDemo";

export default function DemoPage() {
  return <DemoShell wide><LiveDemo /></DemoShell>;
}
