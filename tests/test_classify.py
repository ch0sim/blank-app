import pytest

from detector.classify import classify


@pytest.mark.parametrize("path,text,origin,kind", [
    ("api/pay.js", "export default function handler(req,res){}", "zip", "server"),
    ("app/api/checkout/route.ts", "export async function POST(){}", "zip", "server"),
    ("supabase/functions/x/index.ts", "Deno.serve(()=>{})", "zip", "server"),
    ("server.js", "const app = express()", "zip", "server"),
    ("main.py", "from fastapi import FastAPI", "zip", "server"),
    ("src/App.jsx", "const [s,setS]=useState(0)", "zip", "client"),
    ("dist/assets/index-abc.js", "var a=1", "zip", "client"),
    ("index.html", "<script></script>", "zip", "client"),
    (".env", "A=1", "zip", "config"),
    ("vite.config.ts", "export default {}", "zip", "config"),
    ("lib/util.js", "export const add=(a,b)=>a+b", "zip", "unknown"),
    ("lib/util.js", "anything", "upload", "client"),
    ("https://x.com/app.js", "anything", "url", "client"),
    ("app/api/x/route.ts", '"use client"\nconst a=1', "zip", "client"),
    ("mygame/api/score.js", "module.exports=(req,res)=>{}", "zip", "server"),
    ("src/app.js", "const a=1", "zip", "unknown"),
    ("app.js", "const app = express()", "zip", "server"),
])
def test_classify(path, text, origin, kind):
    assert classify(path, text, origin) == kind
