import DOMPurify from 'isomorphic-dompurify';

type CommentProps = { author: string; body: string };

export function Comment({ author, body }: CommentProps) {
  const clean = DOMPurify.sanitize(body);
  return (
    <article>
      <h3>{author}</h3>
      <div dangerouslySetInnerHTML={{ __html: clean }} />
    </article>
  );
}
