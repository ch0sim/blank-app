// AI 대사 생성용 키 (테스트용 가짜 키)
const OPENAI_KEY = "sk-proj-FAKEKEYFORTESTING0000000000000000000000";
let score = 0;

function onEnemyKilled() {
  score += 10;
  document.getElementById("score").textContent = score;
}

async function gameOver() {
  await fetch("/api/leaderboard", {
    method: "POST",
    body: JSON.stringify({ name: playerName, score: score }),
  });
}

async function npcTalk(prompt) {
  const res = await fetch("https://api.openai.com/v1/chat/completions", {
    headers: { Authorization: "Bearer " + OPENAI_KEY },
    method: "POST",
    body: JSON.stringify({ model: "gpt-4o-mini", messages: [{ role: "user", content: prompt }] }),
  });
  return res.json();
}
