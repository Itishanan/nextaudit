type CommentProps = { author: string; body: string };

export function Comment({ author, body }: CommentProps) {
  return (
    <article>
      <h3>{author}</h3>
      {/* VULNERABLE: user-generated HTML rendered without sanitizing */}
      <div dangerouslySetInnerHTML={{ __html: body }} />
    </article>
  );
}
