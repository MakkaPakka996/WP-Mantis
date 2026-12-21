# WordPress 运行测试插件

这个插件用于 WP-Mantis 的功能集成测试，提供公开健康接口、管理员设置接口、 短代码，以及启用和卸载逻辑。插件没有刻意植入漏洞。

| 功能                                  | 预期行为                         |
| ------------------------------------- | -------------------------------- |
| `GET /wp-mantis-runtime/v1/health`    | 返回插件版本和 `ok` 状态         |
| `GET /wp-mantis-runtime/v1/settings`  | 需要 `manage_options` 权限       |
| `POST /wp-mantis-runtime/v1/settings` | 需要相同权限，校验并清理消息文本 |
| `[wp_mantis_runtime_status]`          | 对保存的消息进行 HTML 转义后显示 |
| 启用                                  | 创建默认消息                     |
| 停用                                  | 保留消息                         |
| 卸载                                  | 删除消息                         |

从仓库根目录执行下面命令。镜像需已存在于本机，WordPress 镜像需包含 WP-CLI。 脚本使用已有的 MariaDB 镜像，不自动下载镜像。

```bash
cd reference
.venv/bin/python scripts/test_wp_runtime.py \
  --wordpress-image wordpress-audit-lab:6.9.4-php8.2 --http-port 8088
```

脚本新建数据库、Docker 网络和 WordPress 容器，插件源码以只读方式挂载。 HTTP 客户端在容器内请求 Apache 和 WordPress
REST 入口，不向宿主机发布端口。 网络使用 Docker internal 模式，测试结束后清理本次创建的容器和网络。 运行记录保存在
`reference/static/runs/wp-runtime-*/functional-results.json`。
测试覆盖正常接口调用、角色权限、参数校验、短代码和生命周期行为。
