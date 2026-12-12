package top.niunaijun.blackbox.utils;

import java.util.LinkedList;
import java.util.List;

public class TrieTree {

    
    private final TrieNode root = new TrieNode();

    
    private static class TrieNode {
        char content;
        String word;
        boolean isEnd = false; 
        List<TrieNode> children = new LinkedList<>();

        public TrieNode() {}

        public TrieNode(char content, String word) {
            this.content = content;
            this.word    = word;
        }


        @Override
        public boolean equals(Object object) {
            if (object instanceof TrieNode) {
                return ((TrieNode) object).content == content;
            }
            return false;
        }

        public TrieNode nextNode(char content) {
            for (TrieNode childNode : children) {
                if (childNode.content == content)
                    return childNode;
            }
            return null;
        }
    }

    public void add(String word) {
        TrieNode current = root;
        StringBuilder wordBuilder = new StringBuilder();
        for (int index = 0; index < word.length(); ++index) {
            char content = word.charAt(index);
            wordBuilder.append(content);
            TrieNode node = new TrieNode(content, wordBuilder.toString());
            if (current.children.contains(node)) {
                current = current.nextNode(content);
            } else {
                current.children.add(node);
                current = node;
            }

            if (index == (word.length() - 1))
                current.isEnd = true;
        }
    }

    public void addAll(List<String> words) {
        for (String word : words) {
            add(word);
        }
    }

    /** Drop every word. Needed when a guest process re-binds and the
     * rule set must be rebuilt from scratch. */
    public void clear() {
        root.children.clear();
        root.isEnd = false;
        root.word = null;
    }

    /**
     * Longest-prefix match. (Was shortest-prefix: a broad rule such as
     * /data/data shadowed the specific /data/data/<pkg> rule. Longest
     * match keeps specific rules winning, which per-app guest root's
     * broad virtual-/data rules rely on.)
     */
    public String search(String word) {
        TrieNode current = root;
        String best = null;
        for (int index = 0; index < word.length(); ++index) {
            char content = word.charAt(index);

            TrieNode node = new TrieNode(content, null);
            if (current.children.contains(node))
                current = current.nextNode(content);
            else
                break;

            if (current.isEnd)
                best = current.word;
        }
        return best;
    }
}
