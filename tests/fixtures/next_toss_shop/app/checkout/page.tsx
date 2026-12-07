"use client";
import { loadTossPayments } from "@tosspayments/payment-sdk";

export default function Checkout({ cart }) {
  async function pay() {
    const tossPayments = await loadTossPayments(process.env.NEXT_PUBLIC_TOSS_CLIENT_KEY);
    await tossPayments.requestPayment("카드", {
      amount: cart.total,
      orderId: crypto.randomUUID(),
      orderName: "포인트 1000",
      successUrl: window.location.origin + "/success",
      failUrl: window.location.origin + "/fail",
    });
  }
  return <button onClick={pay}>결제하기</button>;
}
