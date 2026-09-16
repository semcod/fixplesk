"""Small, opt-in non-LLM backends. Their outputs never authorize a repair."""
from __future__ import annotations

import math
import re
from graphlib import CycleError, TopologicalSorter
from statistics import median
from typing import Any, Literal

from .errors import CapabilityError


def constraint_audit(gates: dict[str, bool | None], *, backend: Literal["builtin", "z3"] = "builtin") -> dict[str, Any]:
    if not gates or len(gates) > 256 or any(not re.fullmatch(r"[a-z][a-z0-9_]{0,95}", k) for k in gates):
        raise ValueError("Nieprawidłowy zestaw ograniczeń")
    if any(v is not None and type(v) is not bool for v in gates.values()):
        raise ValueError("Ograniczenie wymaga bool lub None; bez konwersji stringów")
    expected = all(v is True for v in gates.values())
    if backend == "z3":
        try:
            import z3
        except ImportError as exc:
            raise CapabilityError("Backend z3 niedostępny; zainstaluj fixplesk[solver] lub jawnie wybierz builtin") from exc
        solver = z3.Solver()
        solver.set(timeout=1000)
        for key, value in gates.items():
            var = z3.Bool(key)
            solver.add(var == (value is True), var)
        result = solver.check()
        if result == z3.unknown:
            raise CapabilityError("Solver nie ustalił wyniku; brak zgody i brak fallbacku omijającego ograniczenia")
        if (result == z3.sat) != expected:
            raise CapabilityError("Niezgodność solvera z referencyjnymi bramkami; STOP")
    elif backend != "builtin":
        raise ValueError("Backend ograniczeń: builtin albo z3")
    return {"backend": backend, "all_satisfied": expected,
            "unsatisfied": sorted(k for k, v in gates.items() if v is False),
            "unknown": sorted(k for k, v in gates.items() if v is None),
            "authorizes_execution": False,
            "notice": "Sprawdzono tylko zadeklarowane ograniczenia. Nie dowodzi to prawdziwości faktów ani poprawności naprawy."}


def dependency_order(dependencies: dict[str, list[str]], *, backend: Literal["builtin", "networkx"] = "builtin") -> list[str]:
    """Deterministic generations; reject cycles and implicit/unknown dependencies."""
    if not dependencies or len(dependencies) > 1000:
        raise ValueError("Graf wymaga od 1 do 1000 jawnych węzłów")
    for key, values in dependencies.items():
        if not re.fullmatch(r"[a-z][a-z0-9_.-]{0,95}", key) or not isinstance(values, list):
            raise ValueError("Nieprawidłowy węzeł grafu")
        if len(values) > 1000 or any(not isinstance(v, str) for v in values) or len(set(values)) != len(values):
            raise ValueError("Nieprawidłowa lista zależności")
        if set(values) - set(dependencies):
            raise ValueError("Nieznana zależność; brak automatycznego tworzenia węzła")
    if backend == "networkx":
        try:
            import networkx as nx
        except ImportError as exc:
            raise CapabilityError("Zainstaluj fixplesk[graphs] albo jawnie użyj builtin") from exc
        graph = nx.DiGraph()
        graph.add_nodes_from(sorted(dependencies))
        graph.add_edges_from((parent, node) for node, parents in dependencies.items() for parent in parents)
        try:
            return [node for generation in nx.topological_generations(graph) for node in sorted(generation)]
        except nx.NetworkXUnfeasible as exc:
            raise ValueError("Cykl zależności; nie można ułożyć kolejności") from exc
    if backend != "builtin":
        raise ValueError("Backend grafu: builtin albo networkx")
    sorter = TopologicalSorter(dependencies)
    try:
        sorter.prepare()
    except CycleError as exc:
        raise ValueError("Cykl zależności; nie można ułożyć kolejności") from exc
    order = []
    while sorter.is_active():
        generation = sorted(sorter.get_ready())
        order.extend(generation)
        sorter.done(*generation)
    return order


def search_runbooks(query: str, *, backend: Literal["builtin", "sklearn"] = "builtin", limit: int = 5) -> dict[str, Any]:
    from .offline import load_runbooks
    if not isinstance(query, str) or not query.strip() or len(query) > 4000 or not 1 <= limit <= 20:
        raise ValueError("Podaj zapytanie do 4000 znaków i limit 1..20")
    books = load_runbooks().runbooks
    texts = [" ".join([b.id, b.title, *b.patterns, b.summary]) for b in books]
    if backend == "sklearn":
        try:
            from sklearn.feature_extraction.text import TfidfVectorizer
        except ImportError as exc:
            raise CapabilityError("Zainstaluj fixplesk[analysis] albo jawnie użyj builtin") from exc
        vectorizer = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), max_features=20_000, sublinear_tf=True)
        matrix = vectorizer.fit_transform(texts)
        scores = (matrix @ vectorizer.transform([query]).T).toarray().ravel().tolist()
    elif backend == "builtin":
        tokens = lambda text: set(re.findall(r"[\w]+", text.lower(), flags=re.UNICODE))
        wanted = tokens(query)
        scores = [len(wanted & tokens(text)) / max(1, len(wanted | tokens(text))) for text in texts]
    else:
        raise ValueError("Backend wyszukiwania: builtin albo sklearn")
    ranking = sorted(zip(books, scores), key=lambda row: (-row[1], row[0].id))
    return {"backend": backend, "llm_used": False, "network_calls": 0,
            "results": [{"id": b.id, "title": b.title, "similarity": round(float(score), 6),
                         "docs_refs": b.docs_refs} for b, score in ranking[:limit] if score > 0],
            "notice": "Podobieństwo tekstowe służy do wyszukiwania procedur, nie diagnozy przyczyn ani zgody na naprawę."}


def robust_metric_check(baseline: list[float], observations: list[float], *, threshold: float = 3.5) -> dict[str, Any]:
    """Median absolute deviation, descriptive only; no timestamps or causal inference."""
    if not 10 <= len(baseline) <= 100_000 or not 1 <= len(observations) <= 10_000:
        raise ValueError("Wymagane 10..100000 próbek bazowych i 1..10000 obserwacji")
    if type(threshold) not in {float, int} or not math.isfinite(threshold) or threshold <= 0:
        raise ValueError("Próg musi być dodatni i skończony")
    values = baseline + observations
    if any(type(v) not in {float, int} or not math.isfinite(v) for v in values):
        raise ValueError("Metryki muszą być skończonymi liczbami, bez bool/string/NaN")
    centre = median(baseline)
    if not math.isfinite(centre) or any(not math.isfinite(v - centre) for v in values):
        raise ValueError("Przepełnienie zakresu metryk; znormalizuj jednostki wejściowe")
    mad = median(abs(v - centre) for v in baseline)
    if not math.isfinite(mad):
        raise ValueError("Przepełnienie MAD")
    if mad == 0:
        rows = [{"value": v, "status": "indeterminate_zero_mad", "score": None} for v in observations]
    else:
        rows = []
        for value in observations:
            score = abs(value - centre) * 0.6744897501960817 / mad
            if not math.isfinite(score):
                raise ValueError("Przepełnienie wyniku MAD; znormalizuj jednostki")
            rows.append({"value": value, "score": score, "status": "outlier" if score > threshold else "within_baseline"})
    return {"method": "median_absolute_deviation", "baseline_count": len(baseline),
            "median": centre, "mad": mad, "threshold": threshold, "observations": rows,
            "authorizes_execution": False,
            "notice": "Odstępstwo nie jest dowodem przyczyny. Zadbaj osobno o wspólną jednostkę, okno czasu, sezonowość i jakość danych."}
