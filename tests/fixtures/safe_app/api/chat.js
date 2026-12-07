export default async function handler(req, res) {
  const r = await fetch("https://api.openai.com/v1/chat/completions", {
    headers: { Authorization: `Bearer ${process.env.OPENAI_API_KEY}` },
    method: "POST",
    body: JSON.stringify({ model: "gpt-4o-mini", messages: req.body.messages }),
  });
  res.status(200).json(await r.json());
}
