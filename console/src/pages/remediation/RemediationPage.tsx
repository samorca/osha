import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, ClipboardCheck, Play, Plus, ShieldAlert, X } from "lucide-react";
import { useState } from "react";
import type { FormEvent } from "react";
import { Link, useLocation } from "react-router-dom";

import { ROUTES } from "@/app/routes";
import {
  ContentArea,
  ContentSection,
} from "@/components/layout/ContentArea";
import PageHeader from "@/components/layout/PageHeader";
import Button from "@/components/ui/Button";
import Card, { CardContent, CardHeader } from "@/components/ui/Card";
import EmptyState from "@/components/ui/EmptyState";
import ErrorState from "@/components/feedback/ErrorState";
import Input from "@/components/ui/Input";
import Select from "@/components/ui/Select";
import StatusBadge, { normalizeOperationalStatus } from "@/components/ui/StatusBadge";
import {
  approveRemediationPlan,
  createRemediationPlan,
  evaluateDecision,
  executeRemediationPlan,
  getIncidents,
  getRemediationPlans,
} from "@/services/api/endpoints";
import type { RemediationPlanCreateRequest } from "@/types/api";
import { parseJsonObject } from "@/utils/parseJsonObject";

interface PlanForm {
  incidentId: string;
  title: string;
  description: string;
  candidateAction: string;
  provider: string;
  targetJson: string;
  parametersJson: string;
}

function idempotencyKey(prefix: string): string {
  return `${prefix}-${crypto.randomUUID()}`;
}

export default function RemediationPage() {
  const location = useLocation();
  const queryClient = useQueryClient();
  const pageMode = location.pathname.endsWith("/approvals")
    ? "approvals"
    : location.pathname.endsWith("/executions")
      ? "executions"
      : location.pathname.endsWith("/history")
        ? "history"
        : "recommendations";
  const [form, setForm] = useState<PlanForm>({
    incidentId: "",
    title: "",
    description: "",
    candidateAction: "",
    provider: "kubernetes",
    targetJson: "{}",
    parametersJson: "{}",
  });
  const [formError, setFormError] = useState<string | null>(null);

  const incidentsQuery = useQuery({
    queryKey: ["remediation", "incidents"],
    queryFn: () => getIncidents({ limit: 100 }),
  });
  const plansQuery = useQuery({
    queryKey: ["remediation", "plans"],
    queryFn: () => getRemediationPlans({ limit: 1000 }),
    refetchInterval: 15_000,
  });
  const refreshPlans = () =>
    queryClient.invalidateQueries({ queryKey: ["remediation", "plans"] });

  const createMutation = useMutation({
    mutationFn: async (values: PlanForm) => {
      const target = parseJsonObject(values.targetJson, "Target");
      const parameters = parseJsonObject(values.parametersJson, "Parameters");
      const requestId = idempotencyKey("console");
      const decision = await evaluateDecision(
        {
          incident_id: values.incidentId,
          candidate_action: values.candidateAction,
          target,
          context: { source: "osha-console" },
          dry_run: true,
        },
        `decision-${requestId}`,
      );
      const request: RemediationPlanCreateRequest = {
        incident_id: values.incidentId,
        decision_id: decision.decision_id,
        title: values.title,
        description: values.description || undefined,
        risk: "high",
        steps: [{
          step_id: "step-1",
          action: values.candidateAction,
          provider: values.provider,
          target,
          parameters,
          timeout_seconds: 300,
          reversible: false,
        }],
        dry_run: true,
        idempotency_key: `plan-${requestId}`,
      };
      return createRemediationPlan(request);
    },
    onSuccess: () => {
      setFormError(null);
      setForm((current) => ({ ...current, title: "", description: "" }));
      void refreshPlans();
    },
  });
  const approvalMutation = useMutation({
    mutationFn: ({
      planId,
      approved,
      expectedVersion,
    }: {
      planId: string;
      approved: boolean;
      expectedVersion: number;
    }) =>
      approveRemediationPlan(planId, {
        approved,
        reason: approved
          ? "Approved from the OSHA Console."
          : "Rejected from the OSHA Console.",
        expected_plan_version: expectedVersion,
      }),
    onSuccess: refreshPlans,
  });
  const executionMutation = useMutation({
    mutationFn: ({ planId, expectedVersion }: { planId: string; expectedVersion: number }) =>
      executeRemediationPlan(planId, {
        confirm: true,
        dry_run: true,
        idempotency_key: idempotencyKey("dry-run"),
        expected_plan_version: expectedVersion,
      }),
    onSuccess: refreshPlans,
  });

  const plans = plansQuery.data?.plans ?? [];
  const visiblePlans =
    pageMode === "approvals"
      ? plans.filter((plan) => plan.status === "pending_approval")
      : pageMode === "executions"
        ? plans.filter((plan) =>
            ["executing", "executed", "completed", "failed", "rolled_back"].includes(plan.status),
          )
        : plans;
  const pageTitle =
    pageMode === "approvals"
      ? "Remediation approvals"
      : pageMode === "executions"
        ? "Remediation executions"
        : pageMode === "history"
          ? "Remediation history"
          : "Recommendations";

  function submitPlan(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setFormError(null);
    try {
      parseJsonObject(form.targetJson, "Target");
      parseJsonObject(form.parametersJson, "Parameters");
      createMutation.mutate(form);
    } catch (error) {
      setFormError(error instanceof Error ? error.message : "Invalid plan data.");
    }
  }

  return (
    <ContentArea size="wide">
      <PageHeader
        eyebrow="Remediation"
        title={pageTitle}
        description="Create guarded plans from real incidents, require human approval, and run Console executions in dry-run mode only."
        status={
          <StatusBadge
            status={plansQuery.isError ? "failed" : "unknown"}
            label={plansQuery.isError ? "API unavailable" : `${plans.length} plans`}
            size="sm"
          />
        }
      />

      <nav className="page-navigation" aria-label="Remediation views">
        {[
          ["Recommendations", ROUTES.remediation.recommendations],
          ["Approvals", ROUTES.remediation.approvals],
          ["Executions", ROUTES.remediation.executions],
          ["History", ROUTES.remediation.history],
        ].map(([label, path]) => (
          <Link
            key={path}
            className={`page-navigation__link${location.pathname === path ? " page-navigation__link--active" : ""}`}
            to={path}
          >
            {label}
          </Link>
        ))}
      </nav>

      {pageMode === "recommendations" && (
        <ContentSection title="Create a remediation plan" description="Plans are created as dry-runs and require approval before execution.">
          <Card>
            <CardContent>
              <form className="osha-feature-form osha-feature-form--grid" onSubmit={submitPlan}>
                <Select
                  label="Incident"
                  value={form.incidentId}
                  onChange={(event) => setForm({ ...form, incidentId: event.target.value })}
                  options={(incidentsQuery.data?.incidents ?? []).map((incident) => ({
                    value: incident.incident_id,
                    label: `${incident.title} · ${incident.severity} · ${incident.incident_id}`,
                  }))}
                  placeholder="Select an existing incident"
                  required
                  fullWidth
                />
                <Input label="Plan title" value={form.title} onChange={(event) => setForm({ ...form, title: event.target.value })} required fullWidth />
                <Input label="Candidate action" value={form.candidateAction} onChange={(event) => setForm({ ...form, candidateAction: event.target.value })} placeholder="e.g. restart" required fullWidth />
                <Input label="Provider" value={form.provider} onChange={(event) => setForm({ ...form, provider: event.target.value })} required fullWidth />
                <Input label="Target JSON" value={form.targetJson} onChange={(event) => setForm({ ...form, targetJson: event.target.value })} description='Example: {"namespace":"default","name":"api"}' fullWidth />
                <Input label="Parameters JSON" value={form.parametersJson} onChange={(event) => setForm({ ...form, parametersJson: event.target.value })} fullWidth />
                <Input label="Description" value={form.description} onChange={(event) => setForm({ ...form, description: event.target.value })} fullWidth />
                {formError && <p className="osha-feature-error" role="alert">{formError}</p>}
                {createMutation.isError && <ErrorState title="Could not create remediation plan" error={createMutation.error} size="sm" showTechnicalDetails />}
                {incidentsQuery.isError && <ErrorState title="Could not load incidents" error={incidentsQuery.error} size="sm" showTechnicalDetails onRetry={() => void incidentsQuery.refetch()} />}
                <div className="osha-feature-form__actions">
                  <Button type="submit" variant="primary" loading={createMutation.isPending} leftIcon={<Plus size={15} />}>Create dry-run plan</Button>
                  <span className="text-secondary">Risk is set to high so approval is required.</span>
                </div>
              </form>
            </CardContent>
          </Card>
        </ContentSection>
      )}

      <ContentSection
        title={pageMode === "approvals" ? "Awaiting approval" : "Plans"}
        description="Plan status, approval state, and execution outcomes come directly from the remediation API."
      >
        {plansQuery.isError && (
          <ErrorState
            title="Could not load remediation plans"
            error={plansQuery.error}
            showTechnicalDetails
            onRetry={() => void plansQuery.refetch()}
          />
        )}
        {visiblePlans.length === 0 && !plansQuery.isError && (
          <EmptyState
            title={pageMode === "approvals" ? "No plans awaiting approval" : "No remediation plans"}
            description={pageMode === "recommendations"
              ? "Create a plan from an existing incident. The API does not provide fabricated recommendations."
              : "The remediation API has not returned plans for this view."}
            icon={<ClipboardCheck size={24} strokeWidth={1.8} />}
            compact
          />
        )}
        <div className="osha-feature-list">
          {visiblePlans.map((plan) => (
            <Card key={plan.plan_id}>
              <CardHeader
                title={plan.title}
                description={`${plan.incident_id} · ${plan.decision_id}`}
                icon={<ShieldAlert size={17} strokeWidth={1.8} />}
                action={<StatusBadge status={normalizeOperationalStatus(plan.status)} label={plan.status.replaceAll("_", " ")} size="sm" />}
              />
              <CardContent>
                <div className="osha-feature-summary">
                  <div><span className="osha-feature-label">Risk / mode</span><strong>{plan.risk} · {plan.dry_run ? "dry-run" : "live"}</strong></div>
                  <div><span className="osha-feature-label">Approval</span><strong>{plan.approval_required ? (plan.approved_by ?? "Required") : "Not required"}</strong></div>
                  <div><span className="osha-feature-label">Created</span><strong>{new Date(plan.created_at).toLocaleString()}</strong></div>
                </div>
                {plan.description && <p>{plan.description}</p>}
                <ul className="osha-feature-steps">
                  {plan.steps.map((step) => (
                    <li key={step.step_id}>
                      <strong>{step.action}</strong>
                      <span>{step.provider} · {step.state}</span>
                    </li>
                  ))}
                </ul>
                <div className="osha-feature-form__actions">
                  {plan.status === "pending_approval" && (
                    <>
                      <Button
                        variant="success"
                        size="sm"
                        loading={approvalMutation.isPending}
                        leftIcon={<Check size={14} />}
                        onClick={() => approvalMutation.mutate({ planId: plan.plan_id, approved: true, expectedVersion: plan.version })}
                      >
                        Approve
                      </Button>
                      <Button
                        variant="danger"
                        size="sm"
                        loading={approvalMutation.isPending}
                        leftIcon={<X size={14} />}
                        onClick={() => approvalMutation.mutate({ planId: plan.plan_id, approved: false, expectedVersion: plan.version })}
                      >
                        Reject
                      </Button>
                    </>
                  )}
                  {plan.status === "approved" && (
                    <Button
                      variant="primary"
                      size="sm"
                      loading={executionMutation.isPending}
                      leftIcon={<Play size={14} />}
                      onClick={() => executionMutation.mutate({ planId: plan.plan_id, expectedVersion: plan.version })}
                    >
                      Execute dry-run
                    </Button>
                  )}
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
        {(approvalMutation.isError || executionMutation.isError) && (
          <ErrorState
            title="Remediation action failed"
            error={approvalMutation.error ?? executionMutation.error}
            size="sm"
            showTechnicalDetails
          />
        )}
      </ContentSection>
    </ContentArea>
  );
}
