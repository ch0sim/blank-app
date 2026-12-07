import { supabase } from "./supabase";

export async function claimDailyBonus(userId, points) {
  await supabase.from("profiles").update({ points: points + 100 }).eq("id", userId);
}
