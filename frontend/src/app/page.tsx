import { AppBar } from "@/components/AppBar";
import { NewCase } from "@/features/case/NewCase";

export default function StartPage() {
  return (
    <div className="app">
      <AppBar />
      <main className="start" id="main"><NewCase /></main>
    </div>
  );
}
