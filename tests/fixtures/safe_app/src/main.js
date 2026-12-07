import { initializeApp } from "firebase/app";

const firebaseConfig = {
  apiKey: "AIzaFAKEFIREBASEPUBLICKEY00000000000000",
  authDomain: "demo-game.firebaseapp.com",
  projectId: "demo-game",
};
initializeApp(firebaseConfig);

async function ask(messages) {
  const res = await fetch("/api/chat", { method: "POST", body: JSON.stringify({ messages }) });
  document.getElementById("answer").textContent = (await res.json()).text;
}
