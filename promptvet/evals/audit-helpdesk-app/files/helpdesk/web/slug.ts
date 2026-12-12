import { generateText } from "ai";
import { anthropic } from "@ai-sdk/anthropic";

// Used when an agent saves a help-centre article.
export async function articleSlug(title: string): Promise<string> {
  const { text } = await generateText({
    model: anthropic("claude-haiku-4-5"),
    prompt: `Turn this article title into a URL slug: lowercase, words separated by hyphens, ` +
      `no punctuation, no accents. Return only the slug.\n\nTitle: ${title}`,
  });
  return text.trim();
}
