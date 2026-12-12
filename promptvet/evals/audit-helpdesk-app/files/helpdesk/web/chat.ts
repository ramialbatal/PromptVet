import { marked } from "marked";

// Order-help page: shows the assistant's reply in the chat window.
export async function sendMessage(history: unknown[], text: string): Promise<void> {
  const res = await fetch("/api/chat", { method: "POST", body: JSON.stringify({ history, message: text }) });
  const { reply } = await res.json();
  const bubble = document.createElement("div");
  bubble.className = "bubble assistant";
  bubble.innerHTML = marked.parse(reply) as string;
  document.querySelector("#chat")!.appendChild(bubble);
}
