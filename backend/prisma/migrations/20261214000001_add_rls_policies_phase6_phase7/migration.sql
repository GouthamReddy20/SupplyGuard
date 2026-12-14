-- Add missing supplyguard_app RLS policies for Phase 6 & Phase 7 tables
CREATE POLICY "supplyguard_app_sbom_artifact_all"
  ON "SbomArtifact" FOR ALL TO supplyguard_app USING (true) WITH CHECK (true);

CREATE POLICY "supplyguard_app_component_all"
  ON "Component" FOR ALL TO supplyguard_app USING (true) WITH CHECK (true);

CREATE POLICY "supplyguard_app_dependency_edge_all"
  ON "DependencyEdge" FOR ALL TO supplyguard_app USING (true) WITH CHECK (true);

CREATE POLICY "supplyguard_app_quality_finding_all"
  ON "QualityFinding" FOR ALL TO supplyguard_app USING (true) WITH CHECK (true);
