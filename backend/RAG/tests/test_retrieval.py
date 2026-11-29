from RAG.retrieval import retrieve_knowledge


class FakeEmbedder:
    model_name = "fake-model"

    def embed_one(self, text):
        assert "T1110" in text
        return [0.25, 0.75]


class FakeConnection:
    def __init__(self):
        self.calls = []

    def execute(self, query, params):
        self.calls.append((query, params))
        if "WHERE technique_id = ANY" in query:
            return FakeResult([{"chunk_key": "exact", "technique_id": "T1110", "content": "exact"}])
        return FakeResult([
            {"chunk_key": "exact", "technique_id": "T1110", "content": "duplicate"},
            {"chunk_key": "semantic", "technique_id": "T1059", "content": "semantic"},
        ])


class FakeResult:
    def __init__(self, rows):
        self.rows = rows

    def fetchall(self):
        return self.rows


def test_retrieval_prefers_exact_techniques_and_deduplicates_vector_results():
    conn = FakeConnection()

    rows = retrieve_knowledge(
        conn,
        '{"technique":"T1110"}',
        ["T1110"],
        top_k=2,
        embedder=FakeEmbedder(),
    )

    assert [row["chunk_key"] for row in rows] == ["exact", "semantic"]
    assert len(conn.calls) == 2
    assert conn.calls[0][1][0] == ["T1110"]

