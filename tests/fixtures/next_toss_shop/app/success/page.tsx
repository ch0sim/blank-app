"use client";
import { useEffect } from "react";
import { supabase } from "@/lib/supabase";

export default function Success({ searchParams }) {
  useEffect(() => {
    if (searchParams.paymentKey) {
      supabase.from("profiles").update({ points: 1000 }).eq("id", searchParams.userId);
    }
  }, []);
  return <p>결제가 완료되었어요!</p>;
}
