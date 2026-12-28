import json
import os
import typer
import uvicorn
from psamt.scanner import run_scan
from psamt.advisories import AdvisoryLookupError, search_nvd_candidates

app = typer.Typer(help="PHP Security Advisory Monitoring Toolkit")

@app.command()
def scan(output: str = typer.Option(None, help="Optional JSON output path")):
    result = run_scan(persist=True)
    rendered = json.dumps(result, indent=2)
    if output:
        with open(output, "w", encoding="utf-8") as f:
            f.write(rendered)
        typer.echo(f"Scan saved to {output}")
    else:
        typer.echo(rendered)

@app.command()
def serve():
    host = os.getenv("PSAMT_HOST", "127.0.0.1")
    port = int(os.getenv("PSAMT_PORT", "8000"))
    uvicorn.run("psamt.web:app", host=host, port=port, reload=False)

@app.command()
def cve(keyword: str = "PHP", limit: int = 20):
    import asyncio
    try:
        result = asyncio.run(search_nvd_candidates(keyword, limit))
    except AdvisoryLookupError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1)
    typer.echo(json.dumps(result, indent=2))

if __name__ == "__main__":
    app()
