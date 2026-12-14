using LLMSanitizer.Core.Models;

namespace LLMSanitizer.Core.Engine;

/// <summary>
/// Разрешает пересекающиеся совпадения от разных детекторов за O(N log N):
/// 1. Приоритет слоёв: ManualRule &gt; CustomRegex &gt; PemBlock &gt; KeyValueContext &gt; SpecificToken &gt; NetworkOrPii &gt; Entropy.
/// 2. При равном приоритете побеждает более длинное совпадение.
/// 3. При равной длине побеждает более раннее по индексу Start.
/// </summary>
public static class OverlapResolver
{
    private struct AvlNode
    {
        public int Start;
        public int End;
        public int Left;
        public int Right;
        public int Height;
    }

    public static List<SecretMatch> Resolve(IReadOnlyList<SecretMatch> candidates)
    {
        if (candidates is null || candidates.Count == 0)
            return [];

        if (candidates.Count == 1)
            return [candidates[0]];

        var ranked = new SecretMatch[candidates.Count];
        for (int i = 0; i < candidates.Count; i++)
            ranked[i] = candidates[i];

        Array.Sort(ranked, CompareByRank);

        var nodes = new AvlNode[ranked.Length];
        int nodeCount = 0;
        int root = -1;

        var accepted = new List<SecretMatch>(ranked.Length);

        for (int i = 0; i < ranked.Length; i++)
        {
            SecretMatch candidate = ranked[i];
            if (!HasOverlap(nodes, root, candidate.Start, candidate.End))
            {
                root = Insert(nodes, ref nodeCount, root, candidate.Start, candidate.End);
                accepted.Add(candidate);
            }
        }

        accepted.Sort(static (a, b) => a.Start.CompareTo(b.Start));
        return accepted;
    }

    private static int CompareByRank(SecretMatch a, SecretMatch b)
    {
        int prioCmp = ((int)b.Priority).CompareTo((int)a.Priority);
        if (prioCmp != 0)
            return prioCmp;

        int lenCmp = b.Length.CompareTo(a.Length);
        if (lenCmp != 0)
            return lenCmp;

        int startCmp = a.Start.CompareTo(b.Start);
        if (startCmp != 0)
            return startCmp;

        return ((int)a.Category).CompareTo((int)b.Category);
    }

    /// <summary>
    /// В дереве попарно непересекающихся интервалов [Start, End) проверяет за O(log K),
    /// пересекается ли [start, end) хотя бы с одним принятым интервалом.
    /// Достаточно найти принятый интервал с максимальным Start &lt; end и проверить его End &gt; start.
    /// </summary>
    private static bool HasOverlap(AvlNode[] nodes, int root, int start, int end)
    {
        int curr = root;
        int lastBeforeEnd = -1;

        while (curr != -1)
        {
            if (nodes[curr].Start < end)
            {
                lastBeforeEnd = curr;
                curr = nodes[curr].Right;
            }
            else
            {
                curr = nodes[curr].Left;
            }
        }

        return lastBeforeEnd != -1 && nodes[lastBeforeEnd].End > start;
    }

    private static int Insert(AvlNode[] nodes, ref int nodeCount, int nodeIdx, int start, int end)
    {
        if (nodeIdx == -1)
        {
            int newIdx = nodeCount++;
            nodes[newIdx] = new AvlNode
            {
                Start = start,
                End = end,
                Left = -1,
                Right = -1,
                Height = 1
            };
            return newIdx;
        }

        if (start < nodes[nodeIdx].Start)
            nodes[nodeIdx].Left = Insert(nodes, ref nodeCount, nodes[nodeIdx].Left, start, end);
        else
            nodes[nodeIdx].Right = Insert(nodes, ref nodeCount, nodes[nodeIdx].Right, start, end);

        UpdateHeight(nodes, nodeIdx);
        return Balance(nodes, nodeIdx);
    }

    private static int GetHeight(AvlNode[] nodes, int idx) => idx == -1 ? 0 : nodes[idx].Height;

    private static void UpdateHeight(AvlNode[] nodes, int idx)
    {
        int hl = GetHeight(nodes, nodes[idx].Left);
        int hr = GetHeight(nodes, nodes[idx].Right);
        nodes[idx].Height = (hl > hr ? hl : hr) + 1;
    }

    private static int GetBalanceFactor(AvlNode[] nodes, int idx) =>
        idx == -1 ? 0 : GetHeight(nodes, nodes[idx].Left) - GetHeight(nodes, nodes[idx].Right);

    private static int RotateRight(AvlNode[] nodes, int y)
    {
        int x = nodes[y].Left;
        int t2 = nodes[x].Right;

        nodes[x].Right = y;
        nodes[y].Left = t2;

        UpdateHeight(nodes, y);
        UpdateHeight(nodes, x);
        return x;
    }

    private static int RotateLeft(AvlNode[] nodes, int x)
    {
        int y = nodes[x].Right;
        int t2 = nodes[y].Left;

        nodes[y].Left = x;
        nodes[x].Right = t2;

        UpdateHeight(nodes, x);
        UpdateHeight(nodes, y);
        return y;
    }

    private static int Balance(AvlNode[] nodes, int idx)
    {
        int bf = GetBalanceFactor(nodes, idx);

        if (bf > 1)
        {
            if (GetBalanceFactor(nodes, nodes[idx].Left) < 0)
                nodes[idx].Left = RotateLeft(nodes, nodes[idx].Left);
            return RotateRight(nodes, idx);
        }

        if (bf < -1)
        {
            if (GetBalanceFactor(nodes, nodes[idx].Right) > 0)
                nodes[idx].Right = RotateRight(nodes, nodes[idx].Right);
            return RotateLeft(nodes, idx);
        }

        return idx;
    }
}