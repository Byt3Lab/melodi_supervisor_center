from core.page_builder import Page, Component
from core.routing import Request, Response
from core.routing.decorator import require_permission
from base.components import admin_layout


class SupervisorCenterWebController:
    @staticmethod
    @require_permission("melodi_supervisor_center.fleet:read")
    async def index(request: Request, response: Response):
        content = Component(module_name="melodi_supervisor_center", name="supervisor_center_spa")
        content.add_template("spa.html")
        page = Page(
            request.module.t("supervisor_center.title", "MELODI Supervisor Center"),
            admin_layout(content),
        )
        return await response.render_page(page)
