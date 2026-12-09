/** 在指定文档加载脚本，可为等待脚本就绪的流程设置超时。 */
export function loadScript(src: string, doc = document, timeout?: number): Promise<void> {
  return new Promise((resolve, reject) => {
    const script = doc.createElement("script");
    script.src = src;
    const timer = timeout === undefined ? undefined : setTimeout(fail, timeout);

    /** 清除超时和事件回调。 */
    function cleanup(): void {
      clearTimeout(timer);
      script.onload = null;
      script.onerror = null;
    }

    /** 移除失败的脚本，以便下次重新加载。 */
    function fail(): void {
      cleanup();
      script.remove();
      reject(new Error(`脚本加载失败：${src}`));
    }

    /** 脚本加载完成。 */
    script.onload = () => {
      cleanup();
      resolve();
    };
    script.onerror = fail;
    doc.head.appendChild(script);
  });
}
