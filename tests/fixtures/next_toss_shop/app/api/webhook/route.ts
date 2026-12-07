export async function POST(req: Request) {
  const event = JSON.parse(await req.text());
  if (event.type === "checkout.session.completed") {
    await grantPoints(event.data.object.metadata.userId);
  }
  return new Response("ok");
}
