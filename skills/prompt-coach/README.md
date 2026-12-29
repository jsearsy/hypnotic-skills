# Prompt Coach

See how an assistant might read your request, then make it clearer without losing the details that matter. Works with everyday questions, creative briefs, study prompts, and technical tasks.

```bash
npx skills add jsearsy/hypnotic-skills --skill prompt-coach
```

## Try a mode

| Mode | Example in Codex | What happens |
| --- | --- | --- |
| Quick | `$prompt-coach Quick: Could you please give me three titles for my essay?` | Returns only the revised prompt. |
| Coach (default) | `$prompt-coach Help me study this chapter.` | Shows likely interpretations, explains the most useful edit, and compares the wording and length. |
| Learn | `$prompt-coach Learn: Help me study this chapter.` | Offers a hint and waits for your revision. Say "skip" to see a suggested rewrite. |

In other assistants, select Prompt Coach using the host's skill menu or invocation syntax. You can also paste the [instructions](./SKILL.md) into a chat and follow them with your prompt.

## Example review

> Could you please help me study this chapter for my exam?

An assistant might summarize the chapter or quiz you. If you want recall practice, replace "help me study" with "quiz me" to name the activity.

> Quiz me on this chapter for my exam.

The rewrite uses 8 words instead of 11 and keeps the exam context.

## Get more feedback

- Add "score my prompt" to any mode for a rating out of 8. Clarity, specificity, efficiency, and completeness each earn 0 to 2 points with a brief reason. The score is a coaching aid. Extra detail can improve a prompt.
- Paste the reply you received to check whether the assistant missed a clear instruction.
- Share several prompts to spot recurring habits. The coach uses examples in the available context and keeps no profile.
- Ask for a reusable template to turn changing details into placeholders.

This skill infers likely readings from visible text. It has no access to private model reasoning. It has no scripts or network calls. Your assistant's own data handling still applies, so remove secrets before sharing examples.
