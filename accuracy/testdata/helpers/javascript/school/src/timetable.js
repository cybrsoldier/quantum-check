const DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri'];
const HOURS = 8;

export function week(db, form) {
  const lessons = db.prepare('SELECT * FROM lessons WHERE form = ?').all(form);
  const plan = Object.fromEntries(DAYS.map((day) => [day, Array(HOURS).fill(null)]));
  for (const { day, hour, subject, room } of lessons) {
    plan[day][hour - 1] = { subject, room };
  }
  return plan;
}

/** The screen in the hall shows one letter for each lesson, `.` is a free hour. */
export function encode(plan) {
  return DAYS.map((day) => {
    const letters = plan[day].map((lesson) => (lesson ? lesson.subject[0].toUpperCase() : '.'));
    return `${day} ${letters.join('')}`;
  }).join('\n');
}

/** Teachers sign the lesson in the class book when it is over. */
export function sign(db, lessonId, teacher) {
  const lesson = db.prepare('SELECT * FROM lessons WHERE id = ?').get(lessonId);
  if (lesson.teacher !== teacher.id) throw new Error('This is not your lesson');
  db.prepare('UPDATE lessons SET signed = ? WHERE id = ?').run(new Date().toISOString(), lessonId);
}

export function signAll(db, teacher, lessonIds) {
  for (const id of lessonIds) sign(db, id, teacher);
}
