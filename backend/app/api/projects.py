from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session
from uuid import UUID

from app.api.deps import get_current_user, require_trusted_origin
from app.core.database import get_db
from app.models.project import Project
from app.models.user import User
from app.schemas.projects import ProjectCreate, ProjectRead, ProjectUpdate
from app.models.finding_scope import FindingScope
from app.schemas.finding_scope import FindingScopeEnroll, FindingScopeRead, FindingScopeRollover
from app.services.finding_scopes import ScopeOperationError, enroll_scope, rollover_scope

router = APIRouter(
    prefix="/projects",
    tags=["projects"],
    dependencies=[Depends(require_trusted_origin)],
)


def _owned_project(db: Session, project_id: int, owner_id: UUID) -> Project:
    project = db.scalar(
        select(Project).where(
            Project.id == project_id,
            Project.owner_id == owner_id,
            Project.is_archived.is_(False),
        )
    )
    if project is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found")
    return project


@router.post("", response_model=ProjectRead, status_code=status.HTTP_201_CREATED)
def create_project(
    payload: ProjectCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Project:
    project = Project(
        owner_id=current_user.id,
        name=payload.name,
        repository_url=payload.repository_url,
    )
    db.add(project)
    db.commit()
    db.refresh(project)
    return project


@router.post("/{project_id}/finding-scope", response_model=FindingScopeRead)
def enroll_project_scope(
    project_id: int,
    payload: FindingScopeEnroll,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> FindingScope:
    _owned_project(db, project_id, current_user.id)
    try:
        scope, _created = enroll_scope(db, project_id, payload.target_identity)
        db.commit()
        db.refresh(scope)
        return scope
    except ScopeOperationError as exc:
        db.rollback()
        code = status.HTTP_404_NOT_FOUND if exc.category == "project_not_found" else status.HTTP_409_CONFLICT
        raise HTTPException(status_code=code, detail=str(exc)) from None


@router.post("/{project_id}/finding-scope/rollover", response_model=FindingScopeRead)
def rollover_project_scope(
    project_id: int,
    payload: FindingScopeRollover,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> FindingScope:
    _owned_project(db, project_id, current_user.id)
    try:
        scope = rollover_scope(
            db, project_id, payload.target_identity, payload.retirement_reason
        )
        db.commit()
        db.refresh(scope)
        return scope
    except ScopeOperationError as exc:
        db.rollback()
        code = status.HTTP_404_NOT_FOUND if exc.category == "project_not_found" else status.HTTP_409_CONFLICT
        raise HTTPException(status_code=code, detail=str(exc)) from None


@router.get("", response_model=list[ProjectRead])
def list_projects(
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[Project]:
    return list(
        db.scalars(
            select(Project)
            .where(Project.owner_id == current_user.id, Project.is_archived.is_(False))
            .order_by(Project.created_at.desc(), Project.id.desc())
            .limit(limit)
            .offset(offset)
        ).all()
    )


@router.get("/{project_id}", response_model=ProjectRead)
def get_project(
    project_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Project:
    return _owned_project(db, project_id, current_user.id)


@router.patch("/{project_id}", response_model=ProjectRead)
def update_project(
    project_id: int,
    payload: ProjectUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Project:
    project = _owned_project(db, project_id, current_user.id)
    changes = payload.model_dump(exclude_unset=True)
    if "name" in changes and changes["name"] is not None:
        project.name = changes["name"]
    if "repository_url" in changes:
        project.repository_url = changes["repository_url"]
    db.commit()
    db.refresh(project)
    return project


@router.delete("/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
def archive_project(
    project_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    project = _owned_project(db, project_id, current_user.id)
    project.is_archived = True
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
