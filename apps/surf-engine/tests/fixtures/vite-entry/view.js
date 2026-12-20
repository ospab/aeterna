export function mount(root, title) {
    const heading = document.createElement('h1');
    heading.textContent = title;
    const button = document.createElement('button');
    let count = 0;
    button.textContent = 'Count: 0';
    button.addEventListener('click', () => { button.textContent = 'Count: ' + ++count; });
    root.replaceChildren(heading, button);
}
